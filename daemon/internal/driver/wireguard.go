package driver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/dns"
	"github.com/Chiloute/vpn-tui/daemon/internal/netinfo"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
	"github.com/Chiloute/vpn-tui/daemon/internal/state"
	"github.com/Chiloute/vpn-tui/daemon/internal/wg"
	"github.com/vishvananda/netlink"
)

type WireGuard struct {
	Store            *profile.Store
	HandshakeTimeout time.Duration // default 180s
	CheckEvery       time.Duration // default 5s
	HandshakeWait    time.Duration // max wait for the first handshake in Up, default 10s (not --connect-timeout: main.go is out of scope)
	DNS              dns.Backend   // nil: DNS is not applied (warned)
}

// tunnel wraps a link; a stale handshake kills it like a vanished interface does.
func (d WireGuard) tunnel(ctx context.Context, p *profile.Profile, l *wg.Link) (*diagTunnel, []string) {
	to, every := d.HandshakeTimeout, d.CheckEvery
	if to <= 0 {
		to = 180 * time.Second
	}
	if every <= 0 {
		every = 5 * time.Second
	}
	start := time.Now()
	idx := ifindex() // shortcut: a reconnection racing the teardown is only vetoed once its iface exists
	be, rec := recordDNS(d.DNS)
	stop, warns := withDNS(ctx, be, p, nil, l.Down)
	t := newTunnel(func(ctx context.Context) <-chan struct{} {
		return watchHandshake(ctx, l.LastHandshake, func() uint64 { _, tx := l.Stats(); return tx }, start, to, every, time.Now)
	}, stop, l.Stats, func() bool { cur := ifindex(); return cur == 0 || cur == idx })
	return &diagTunnel{tunnel: t, rec: rec, hs: l.LastHandshake}, warns
}

// dnsRec decorates a dns.Backend to remember what was successfully applied.
type dnsRec struct {
	dns.Backend
	mu   sync.Mutex
	info state.DNSInfo
}

func (r *dnsRec) Apply(ctx context.Context, iface string, servers []netip.Addr, domains []string, force bool) error {
	err := r.Backend.Apply(ctx, iface, servers, domains, force)
	if err == nil {
		di := state.DNSInfo{Backend: r.Name(), Domains: slices.Clone(domains)}
		for _, a := range servers {
			di.Servers = append(di.Servers, a.String())
		}
		r.mu.Lock()
		r.info = di
		r.mu.Unlock()
	}
	return err
}

// recordDNS keeps a nil backend nil (withDNS then warns).
func recordDNS(b dns.Backend) (dns.Backend, *dnsRec) {
	if b == nil {
		return nil, nil
	}
	r := &dnsRec{Backend: b}
	return r, r
}

// diagTunnel adds state.Diagnoser to tunnel; hs is the WireGuard last handshake (nil for OpenVPN).
type diagTunnel struct {
	*tunnel
	rec *dnsRec
	hs  func() time.Time
}

func (t *diagTunnel) Diag() state.TunnelDiag {
	var d state.TunnelDiag
	if t.rec != nil {
		t.rec.mu.Lock()
		d.DNS = t.rec.info
		t.rec.mu.Unlock()
	}
	if t.hs != nil {
		if h := t.hs(); !h.IsZero() {
			age := max(time.Since(h), 0)
			d.HandshakeAge = &age
		}
	}
	return d
}

// NeedsResolve is false when every endpoint host is a literal IP.
func (d WireGuard) NeedsResolve(p *profile.Profile) bool {
	c, err := d.config(p)
	if err != nil {
		return true
	}
	for _, pe := range c.Peers {
		if pe.Endpoint == "" {
			continue
		}
		host, _, err := net.SplitHostPort(pe.Endpoint)
		if err != nil {
			return true
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return true
		}
	}
	return false
}

// Adopt re-attaches to the interface left by a previous daemon.
func (d WireGuard) Adopt(ctx context.Context, p *profile.Profile, iface string, _ int) (state.Tunnel, state.Info, error) {
	if iface != Iface {
		return nil, state.Info{}, fmt.Errorf("unexpected interface %q", iface)
	}
	l, err := wg.Adopt(iface)
	if err != nil {
		return nil, state.Info{}, err
	}
	return d.finish(ctx, p, l)
}

func (d WireGuard) finish(ctx context.Context, p *profile.Profile, l *wg.Link) (state.Tunnel, state.Info, error) {
	t, warns := d.tunnel(ctx, p, l)
	info := d.info()
	info.Warnings = warns
	return t, info, nil
}

func (WireGuard) info() state.Info {
	info := state.Info{Iface: Iface, Learned: learned()}
	info.LHOST, _ = netinfo.IPv4(Iface) // IPv6-only tunnel: no LHOST
	info.LHOST6, _ = netinfo.IPv6(Iface)
	return info
}

func (d WireGuard) config(p *profile.Profile) (*wg.Config, error) {
	b, err := d.Store.ReadConfig(p.ID)
	if err != nil {
		return nil, err
	}
	return wg.Parse(b)
}

func (d WireGuard) Endpoints(ctx context.Context, p *profile.Profile) ([]state.Endpoint, error) {
	c, err := d.config(p)
	if err != nil {
		return nil, err
	}
	aps, err := wg.Resolve(ctx, c)
	if err != nil {
		return nil, err
	}
	var out []state.Endpoint
	for _, ap := range aps {
		if ap.IsValid() {
			out = append(out, state.Endpoint{IP: ap.Addr(), Port: int(ap.Port()), Proto: "udp"})
		}
	}
	return out, nil
}

func (d WireGuard) Up(ctx context.Context, p *profile.Profile, s state.Secrets, eps []state.Endpoint) (state.Tunnel, state.Info, error) {
	c, err := d.config(p)
	if err != nil {
		return nil, state.Info{}, err
	}
	if s.PrivateKey == "" {
		return nil, state.Info{}, fmt.Errorf("%w: missing private key", ErrSecrets)
	}
	aps := make([]netip.AddrPort, len(c.Peers))
	next := 0
	for i, pe := range c.Peers {
		if pe.HasPresharedKey && s.PresharedKey == "" {
			return nil, state.Info{}, fmt.Errorf("%w: missing preshared key", ErrSecrets)
		}
		if pe.Endpoint == "" {
			continue
		}
		if next >= len(eps) {
			return nil, state.Info{}, errors.New("resolved endpoints inconsistent with the profile")
		}
		aps[i] = netip.AddrPortFrom(eps[next].IP, uint16(eps[next].Port))
		next++
	}
	if next != len(eps) {
		return nil, state.Info{}, errors.New("resolved endpoints inconsistent with the profile")
	}
	l, err := wg.Up(ctx, Iface, c, s.PrivateKey, s.PresharedKey, aps)
	if err != nil {
		return nil, state.Info{}, err
	}
	wait := d.HandshakeWait
	if wait <= 0 {
		wait = 10 * time.Second
	}
	if err := l.AwaitHandshake(ctx, c, wait); err != nil { // tears the link down on failure
		return nil, state.Info{}, err
	}
	return d.finish(ctx, p, l)
}

// ifindex returns the index of the tunnel interface (0 if absent).
func ifindex() int {
	if l, err := netlink.LinkByName(Iface); err == nil {
		return l.Attrs().Index
	}
	return 0
}
