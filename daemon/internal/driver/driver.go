// Package driver adapts the wg and ovpn packages to state.Driver.
// Every Up re-reads and re-parses the stored config (defense in depth).
package driver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/dns"
	"github.com/Chiloute/vpn-tui/daemon/internal/dnsstub"
	"github.com/Chiloute/vpn-tui/daemon/internal/netinfo"
	"github.com/Chiloute/vpn-tui/daemon/internal/ovpn"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
)

// Iface is the fixed name of the tunnel interface.
const Iface = "vpntui0"

// teardownDelay is a var for tests.
var teardownDelay = time.Second

// ErrSecrets means required secrets are missing (messages never carry values).
var ErrSecrets = errors.New("missing secrets")

// pushedWait bounds the wait for the server-pushed DNS after CONNECTED (var for tests).
var pushedWait = 200 * time.Millisecond

// startStub is a var for tests. Relay sockets are bound to Iface: they fail closed when the link is down.
var startStub = func(h map[string]string, u []netip.AddrPort, control func(string, string, syscall.RawConn) error) (io.Closer, error) {
	return dnsstub.Start(dnsstub.Addr, h, u, control)
}

// withDNS applies the DNS on Iface and returns stop preceded by a best-effort Revert, plus warnings for
// the user. Servers: the profile's if any, else the pushed ones (pushed may be nil); domains: profile
// plus pushed. With profile hosts, a local stub (dnsstub) answers them and relays the rest to those servers
// only, through Iface (none: REFUSED); it is then the only server applied, and the exact host names join
// the (routing) domains. A failure never kills the tunnel (nft already blocks 53/853 outside it).
func withDNS(ctx context.Context, b dns.Backend, p *profile.Profile, pushed func() ovpn.Pushed, stop func() error) (func() error, []string) {
	var addrs []netip.Addr
	for _, s := range p.DNS.Servers {
		a, err := netip.ParseAddr(s)
		if err != nil {
			slog.Warn("dns: invalid server", "profile", p.ID)
			return stop, []string{"DNS: invalid server in profile, DNS not applied"}
		}
		addrs = append(addrs, a)
	}
	var pu ovpn.Pushed
	if pushed != nil {
		for end := time.Now().Add(pushedWait); ; {
			if pu = pushed(); len(pu.DNS) > 0 || len(addrs) > 0 || !time.Now().Before(end) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if len(addrs) == 0 {
		addrs = pu.DNS
	}
	if len(addrs) == 0 && len(p.Hosts) == 0 {
		return stop, nil
	}
	doms := slices.Clone(p.DNS.Domains)
	for _, d := range pu.Domains {
		if !slices.Contains(doms, d) {
			doms = append(doms, d)
		}
	}
	if b == nil {
		slog.Warn("dns: no backend, DNS not applied", "profile", p.ID)
		return stop, []string{"DNS: no resolvectl/resolvconf available, DNS not applied"}
	}
	var warns []string
	var stub io.Closer
	if len(p.Hosts) > 0 {
		var aps []netip.AddrPort
		for _, a := range addrs {
			aps = append(aps, netip.AddrPortFrom(a, 53))
		}
		if len(aps) == 0 {
			warns = append(warns, "hosts: no tunnel DNS server, other names are refused by the stub")
		}
		if st, err := startStub(p.Hosts, aps, dnsstub.BindToDevice(Iface)); err != nil {
			slog.Warn("dns: cannot start hosts resolver", "profile", p.ID, "err", err)
			warns = append(warns, "DNS: cannot start the hosts resolver, profile hosts not resolved")
		} else {
			stub, addrs = st, []netip.Addr{dnsstub.Self}
			for n := range p.Hosts {
				if d := strings.ToLower(strings.TrimSuffix(n, ".")); !slices.Contains(doms, d) {
					doms = append(doms, d)
				}
			}
		}
	}
	if len(addrs) == 0 {
		return stop, warns
	}
	if err := b.Apply(ctx, Iface, addrs, doms, p.DNS.Force); err != nil {
		slog.Warn("dns: cannot apply", "profile", p.ID, "err", err)
		warns = append(warns, "DNS: cannot apply via "+b.Name()+", DNS not applied")
	}
	return func() error {
		if err := b.Revert(context.WithoutCancel(ctx), Iface); err != nil {
			slog.Warn("dns: cannot revert", "err", err)
		}
		if stub != nil {
			stub.Close()
		}
		return stop()
	}, warns
}

// tunnel implements state.Tunnel.
type tunnel struct {
	stop   func() error
	stats  func() (uint64, uint64)
	dead   <-chan struct{}
	cancel context.CancelFunc
}

func (t *tunnel) Down() error {
	err := t.stop()
	t.cancel()
	return err
}
func (t *tunnel) Dead() <-chan struct{}  { return t.dead }
func (t *tunnel) Stats() (rx, tx uint64) { return t.stats() }

// newTunnel merges the driver's own death signal (own may be nil; its ctx is cancelled by Down) with netinfo.WatchGone.
//
// Once dead, the tunnel is torn down after teardownDelay (time for the manager to lock the firewall first),
// so that a dead interface or process never lingers; safe (may be nil) vetoes that teardown.
func newTunnel(own func(context.Context) <-chan struct{}, stop func() error, stats func() (uint64, uint64), safe func() bool) *tunnel {
	ctx, cancel := context.WithCancel(context.Background())
	var ownCh <-chan struct{}
	if own != nil {
		ownCh = own(ctx)
	}
	gone := netinfo.WatchGone(ctx, Iface)
	out := make(chan struct{})
	go func() {
		select {
		case <-ownCh:
		case <-gone:
		}
		close(out)
		time.Sleep(teardownDelay)
		if ctx.Err() != nil { // Down already ran: a second stop would revert the DNS of the next tunnel
			return
		}
		if safe == nil || safe() {
			if err := stop(); err != nil {
				slog.Warn("tunnel: teardown after death", "err", err)
			}
		}
	}()
	return &tunnel{stop: stop, stats: stats, dead: out, cancel: cancel}
}

var def1 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
	netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"),
	netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"),
}

// learned lists the routes of the interface, minus default routes and def1 halves.
func learned() []netip.Prefix {
	rs, err := netinfo.Routes(Iface)
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, r := range rs {
		if !slices.Contains(def1, r) && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

// watchHandshake closes the returned channel when data was sent without a valid session: the last
// handshake (or start, if none) is older than timeout AND tx grew since it, on two consecutive checks
// (so a first packet after idle, which triggers a new handshake, is not a drop). Idle tunnels stay alive.
// last, tx, now and every are injectable.
func watchHandshake(ctx context.Context, last func() time.Time, tx func() uint64, start time.Time, timeout, every time.Duration, now func() time.Time) <-chan struct{} {
	dead := make(chan struct{})
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		ref, txRef, strikes := start, tx(), 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if hs := last(); !hs.IsZero() && !hs.Equal(ref) {
					ref, txRef = hs, tx() // new handshake: restart the baseline
				}
				if now().Sub(ref) > timeout && tx() > txRef {
					if strikes++; strikes >= 2 {
						close(dead)
						return
					}
				} else {
					strikes = 0
				}
			}
		}
	}()
	return dead
}
