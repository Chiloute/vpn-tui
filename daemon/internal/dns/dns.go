// Package dns applies a profile's DNS settings to the tunnel interface through resolvectl (systemd-resolved) or openresolv.
// The binary is run with an argument array, never through a shell.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

const callTimeout = 5 * time.Second

// domainRe: dotted LDH labels, no leading/trailing dash, no wildcard or "~" prefix.
var domainRe = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// Backend applies per-interface DNS settings. force routes all queries through iface.
type Backend interface {
	Name() string
	Apply(ctx context.Context, iface string, servers []netip.Addr, domains []string, force bool) error
	Revert(ctx context.Context, iface string) error
}

// Resolvectl drives resolvectl (systemd-resolved). Run is injectable for tests (nil: real exec).
type Resolvectl struct {
	Bin string
	Run func(ctx context.Context, bin string, args ...string) error
}

// Resolved is the legacy name of Resolvectl; its Apply keeps the pre-Backend signature.
// Deprecated: use Resolvectl once callers are rewired.
type Resolved Resolvectl

func run(ctx context.Context, bin string, args ...string) error {
	if out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w: %.200s", bin, args[0], err, out)
	}
	return nil
}

func (r *Resolvectl) call(ctx context.Context, args ...string) error {
	f := r.Run
	if f == nil {
		f = run
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	return f(ctx, r.Bin, args...)
}

func validate(iface string, servers []netip.Addr, domains []string) error {
	if !ifaceRe.MatchString(iface) {
		return errors.New("dns: invalid interface")
	}
	for _, s := range servers {
		if !s.IsValid() || s.Zone() != "" {
			return errors.New("dns: invalid address")
		}
	}
	for _, d := range domains {
		if len(d) > 253 || !domainRe.MatchString(d) {
			return errors.New("dns: invalid domain")
		}
	}
	return nil
}

func (r *Resolvectl) Name() string { return "resolvectl" }

// Apply sets servers and routing domains of iface; with force, "~." routes all domains through it.
func (r *Resolvectl) Apply(ctx context.Context, iface string, servers []netip.Addr, domains []string, force bool) error {
	if err := validate(iface, servers, domains); err != nil {
		return err
	}
	if len(servers) == 0 {
		return nil
	}
	args := []string{"dns", iface}
	for _, s := range servers {
		args = append(args, s.String())
	}
	if err := r.call(ctx, args...); err != nil {
		return err
	}
	dom := []string{"domain", iface}
	for _, d := range domains {
		dom = append(dom, "~"+d)
	}
	if force {
		dom = append(dom, "~.")
	}
	if len(dom) > 2 {
		if err := r.call(ctx, dom...); err != nil {
			return err
		}
	}
	return r.call(ctx, "default-route", iface, fmt.Sprint(force))
}

// Revert drops all per-link DNS settings of iface.
func (r *Resolvectl) Revert(ctx context.Context, iface string) error {
	if !ifaceRe.MatchString(iface) {
		return errors.New("dns: invalid interface")
	}
	return r.call(ctx, "revert", iface)
}

// Apply is the legacy entry point (no split-DNS domains).
func (r *Resolved) Apply(ctx context.Context, iface string, servers []netip.Addr, force bool) error {
	return (*Resolvectl)(r).Apply(ctx, iface, servers, nil, force)
}

// Revert drops all per-link DNS settings of iface.
func (r *Resolved) Revert(ctx context.Context, iface string) error {
	return (*Resolvectl)(r).Revert(ctx, iface)
}

// Resolvconf drives openresolv's resolvconf. Run gets the stdin text too (nil: real exec).
type Resolvconf struct {
	Bin string
	Run func(ctx context.Context, bin, stdin string, args ...string) error
}

func (r *Resolvconf) Name() string { return "resolvconf" }

func (r *Resolvconf) call(ctx context.Context, stdin string, args ...string) error {
	f := r.Run
	if f == nil {
		f = func(ctx context.Context, bin, stdin string, args ...string) error {
			c := exec.CommandContext(ctx, bin, args...)
			c.Stdin = strings.NewReader(stdin)
			if out, err := c.CombinedOutput(); err != nil {
				return fmt.Errorf("%s %s: %w: %.200s", bin, args[0], err, out)
			}
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	return f(ctx, r.Bin, stdin, args...)
}

// Apply registers servers and search domains for iface; force makes the entry exclusive (-x).
func (r *Resolvconf) Apply(ctx context.Context, iface string, servers []netip.Addr, domains []string, force bool) error {
	if err := validate(iface, servers, domains); err != nil {
		return err
	}
	if len(servers) == 0 {
		return nil
	}
	var b strings.Builder
	for _, s := range servers {
		b.WriteString("nameserver " + s.String() + "\n")
	}
	if len(domains) > 0 {
		b.WriteString("search " + strings.Join(domains, " ") + "\n")
	}
	args := []string{"-a", iface}
	if force {
		args = append(args, "-x")
	}
	return r.call(ctx, b.String(), args...)
}

func (r *Resolvconf) Revert(ctx context.Context, iface string) error {
	if !ifaceRe.MatchString(iface) {
		return errors.New("dns: invalid interface")
	}
	return r.call(ctx, "", "-d", iface)
}

// Detect picks resolvectl if systemd-resolved answers the probe (nil: `<bin> status`),
// else resolvconf if its binary exists, else nil.
func Detect(resolvectlBin, resolvconfBin string, probe func(ctx context.Context, bin string) error) Backend {
	if probe == nil {
		probe = func(ctx context.Context, bin string) error { return run(ctx, bin, "status") }
	}
	if resolvectlBin != "" {
		ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
		defer cancel()
		if probe(ctx, resolvectlBin) == nil {
			return &Resolvectl{Bin: resolvectlBin}
		}
	}
	if resolvconfBin != "" {
		if p, err := exec.LookPath(resolvconfBin); err == nil {
			return &Resolvconf{Bin: p}
		}
	}
	return nil
}
