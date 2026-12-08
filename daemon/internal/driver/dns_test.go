package driver

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/ovpn"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
)

type fakeDNS struct {
	servers []netip.Addr
	domains []string
	force   bool
	applied int
	reverts int
	err     error
}

func (f *fakeDNS) Name() string { return "fake" }
func (f *fakeDNS) Apply(_ context.Context, _ string, s []netip.Addr, d []string, force bool) error {
	f.applied++
	f.servers, f.domains, f.force = s, d, force
	return f.err
}
func (f *fakeDNS) Revert(context.Context, string) error { f.reverts++; return nil }

func TestWithDNS(t *testing.T) {
	pushedWait = 50 * time.Millisecond
	push := func() ovpn.Pushed {
		return ovpn.Pushed{DNS: []netip.Addr{netip.MustParseAddr("9.9.9.9")}, Domains: []string{"corp.lan", "a.lan"}}
	}
	stopped := 0
	stop := func() error { stopped++; return nil }
	ctx := context.Background()
	ip := netip.MustParseAddr("10.0.0.1")

	f := &fakeDNS{}
	if _, w := withDNS(ctx, f, &profile.Profile{}, nil, stop); f.applied != 0 || w != nil {
		t.Fatal("no servers: nothing to do")
	}

	// profile servers win, domains merged and deduplicated
	p := &profile.Profile{DNS: profile.DNS{Servers: []string{"10.0.0.1"}, Force: true, Domains: []string{"a.lan"}}}
	st, w := withDNS(ctx, f, p, push, stop)
	if w != nil || !reflect.DeepEqual(f.servers, []netip.Addr{ip}) || !f.force || !reflect.DeepEqual(f.domains, []string{"a.lan", "corp.lan"}) {
		t.Fatalf("%+v %v", f, w)
	}
	if err := st(); err != nil || stopped != 1 || f.reverts != 1 {
		t.Fatal("revert then stop expected")
	}

	// pushed used when the profile has none
	f = &fakeDNS{}
	withDNS(ctx, f, &profile.Profile{}, push, stop)
	if !reflect.DeepEqual(f.servers, []netip.Addr{netip.MustParseAddr("9.9.9.9")}) {
		t.Fatalf("%+v", f)
	}

	// Apply error: warning, tunnel kept
	f = &fakeDNS{err: errors.New("boom")}
	if st, w = withDNS(ctx, f, p, nil, stop); st == nil || len(w) != 1 {
		t.Fatalf("%v", w)
	}

	// nil backend: warning; no servers at all: no warning
	if _, w = withDNS(ctx, nil, p, nil, stop); len(w) != 1 {
		t.Fatalf("%v", w)
	}
	if _, w = withDNS(ctx, nil, &profile.Profile{}, nil, stop); w != nil {
		t.Fatalf("%v", w)
	}
}
