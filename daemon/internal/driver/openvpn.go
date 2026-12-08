package driver

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/dns"
	"github.com/Chiloute/vpn-tui/daemon/internal/netinfo"
	"github.com/Chiloute/vpn-tui/daemon/internal/ovpn"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
	"github.com/Chiloute/vpn-tui/daemon/internal/state"
)

type OpenVPN struct {
	Store          *profile.Store
	RunDir, Bin    string
	User, Group    string
	ConnectTimeout time.Duration
	DNS            dns.Backend // nil: DNS is not applied (warned)
}

func (d OpenVPN) config(p *profile.Profile) (*ovpn.Config, error) {
	b, err := d.Store.ReadConfig(p.ID)
	if err != nil {
		return nil, err
	}
	return ovpn.Parse(b)
}

func (d OpenVPN) Endpoints(ctx context.Context, p *profile.Profile) ([]state.Endpoint, error) {
	c, err := d.config(p)
	if err != nil {
		return nil, err
	}
	rs, err := ovpn.Resolve(ctx, c)
	if err != nil {
		return nil, err
	}
	out := make([]state.Endpoint, len(rs))
	for i, r := range rs {
		out[i] = state.Endpoint{IP: r.IP, Port: r.Port, Proto: r.Proto}
	}
	return out, nil
}

// secretErr is an ErrSecrets whose message is shown as is (-32602); never a secret value.
type secretErr string

func (e secretErr) Error() string        { return string(e) }
func (e secretErr) Is(target error) bool { return target == ErrSecrets }

func needsAuth(c *ovpn.Config) bool {
	for _, l := range strings.Split(string(c.Sanitized), "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "auth-user-pass" {
			return true
		}
	}
	return false
}

func needsOTP(c *ovpn.Config) bool {
	for _, l := range strings.Split(string(c.Sanitized), "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "static-challenge" {
			return true
		}
	}
	return false
}

func (d OpenVPN) Up(ctx context.Context, p *profile.Profile, s state.Secrets, eps []state.Endpoint) (state.Tunnel, state.Info, error) {
	c, err := d.config(p)
	if err != nil {
		return nil, state.Info{}, err
	}
	if needsOTP(c) && s.OTP == "" {
		return nil, state.Info{}, fmt.Errorf("%w: OTP required (static-challenge)", ErrSecrets)
	}
	o := ovpn.StartOpts{Bin: d.Bin, RunDir: d.RunDir, ID: p.ID, Iface: Iface, Config: c,
		User: d.User, Group: d.Group, ConnectTimeout: d.ConnectTimeout}
	if needsAuth(c) {
		if s.Username == "" || s.Password == "" {
			return nil, state.Info{}, fmt.Errorf("%w: missing username or password", ErrSecrets)
		}
		o.Username, o.Password, o.OTP = s.Username, s.Password, s.OTP
	}
	for _, n := range c.Inline {
		v := map[string]string{"key": s.Inline.Key, "tls-auth": s.Inline.TLSAuth, "tls-crypt": s.Inline.TLSCrypt, "tls-crypt-v2": s.Inline.TLSCryptV2}[n]
		if v == "" {
			return nil, state.Info{}, secretErr("missing inline secret: " + strings.ReplaceAll(n, "-", "_"))
		}
		if v, err = ovpn.ValidateInline(n, v); err != nil {
			return nil, state.Info{}, secretErr(err.Error())
		}
		if o.Inline == nil {
			o.Inline = map[string]string{}
		}
		o.Inline[n] = v
	}
	for _, e := range eps {
		o.Remotes = append(o.Remotes, ovpn.Resolved{IP: e.IP, Port: e.Port, Proto: e.Proto})
	}
	proc, err := ovpn.Start(ctx, o)
	if err != nil {
		return nil, state.Info{}, err
	}
	info := state.Info{Iface: Iface, LHOST: proc.LocalIP(), Learned: learned()}
	if !info.LHOST.Is4() {
		info.LHOST, _ = netinfo.IPv4(Iface)
	}
	info.LHOST6, _ = netinfo.IPv6(Iface)
	info.PID = proc.Pid()
	t, warns := d.ovpnTunnel(ctx, p, proc)
	info.Warnings = warns
	return t, info, nil
}

func (d OpenVPN) ovpnTunnel(ctx context.Context, p *profile.Profile, proc *ovpn.Process) (*diagTunnel, []string) {
	be, rec := recordDNS(d.DNS)
	stop, warns := withDNS(ctx, be, p, proc.Pushed, proc.Stop)
	t := newTunnel(func(context.Context) <-chan struct{} { return proc.Dead() }, stop,
		func() (uint64, uint64) { rx, tx, _ := netinfo.LinkStats(Iface); return rx, tx }, nil)
	return &diagTunnel{tunnel: t, rec: rec}, warns
}

// NeedsResolve is false when every remote is a literal IP.
func (d OpenVPN) NeedsResolve(p *profile.Profile) bool {
	c, err := d.config(p)
	if err != nil {
		return true
	}
	for _, r := range c.Remotes {
		if _, err := netip.ParseAddr(r.Host); err != nil {
			return true
		}
	}
	return false
}

// Adopt re-attaches to the OpenVPN left by a previous daemon (comm checked by ovpn.Adopt).
func (d OpenVPN) Adopt(ctx context.Context, p *profile.Profile, iface string, pid int) (state.Tunnel, state.Info, error) {
	if iface != Iface {
		return nil, state.Info{}, fmt.Errorf("unexpected interface %q", iface)
	}
	proc, err := ovpn.Adopt(pid, iface, d.RunDir)
	if err != nil {
		return nil, state.Info{}, err
	}
	info := state.Info{PID: pid, Iface: Iface, Learned: learned()}
	info.LHOST, _ = netinfo.IPv4(Iface)
	info.LHOST6, _ = netinfo.IPv6(Iface)
	t, warns := d.ovpnTunnel(ctx, p, proc)
	info.Warnings = warns
	return t, info, nil
}
