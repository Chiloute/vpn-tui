package driver

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"syscall"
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
	name    string
}

func (f *fakeDNS) Name() string {
	if f.name != "" {
		return f.name
	}
	return "fake"
}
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

type fakeStub struct{ closed int }

func (f *fakeStub) Close() error { f.closed++; return nil }

// sameDomains: the profile domains come first, then the names of hosts, which are map keys (random order).
func sameDomains(got []string, first string, rest ...string) bool {
	if len(got) == 0 || got[0] != first {
		return false
	}
	g := slices.Clone(got[1:])
	slices.Sort(g)
	slices.Sort(rest)
	return slices.Equal(g, rest)
}

func TestWithDNSHosts(t *testing.T) {
	pushedWait = 50 * time.Millisecond
	fs := &fakeStub{}
	var gotH map[string]string
	var gotU []netip.AddrPort
	var startErr error
	var gotC func(string, string, syscall.RawConn) error
	startStub = func(h map[string]string, u []netip.AddrPort, c func(string, string, syscall.RawConn) error) (io.Closer, error) {
		gotH, gotU, gotC = h, u, c
		return fs, startErr
	}
	stop := func() error { return nil }
	ctx := context.Background()
	p := &profile.Profile{Hosts: map[string]string{"box.htb": "10.10.11.42", "x": "10.0.0.1"}, DNS: profile.DNS{Domains: []string{"corp.lan"}}}

	// no tunnel servers: the stub starts without upstream (REFUSED), no system fallback
	f := &fakeDNS{name: "resolvectl"}
	st, w := withDNS(ctx, f, p, nil, stop)
	if len(w) != 1 || gotC == nil || !reflect.DeepEqual(f.servers, []netip.Addr{netip.MustParseAddr("127.0.0.153")}) ||
		!sameDomains(f.domains, "corp.lan", "box.htb", "x") || gotH["box.htb"] != "10.10.11.42" {
		t.Fatalf("%+v %v", f, w)
	}
	if len(gotU) != 0 {
		t.Fatalf("%v", gotU)
	}
	if st(); fs.closed != 1 || f.reverts != 1 {
		t.Fatal("Down must revert and stop the stub")
	}

	// profile servers become the upstreams
	p.DNS.Servers = []string{"10.0.0.1"}
	withDNS(ctx, &fakeDNS{}, p, nil, stop)
	if !reflect.DeepEqual(gotU, []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:53")}) {
		t.Fatalf("%v", gotU)
	}

	// stub start failure: warning, profile servers applied as before
	startErr = errors.New("boom")
	f = &fakeDNS{}
	if _, w = withDNS(ctx, f, p, nil, stop); len(w) != 1 || !reflect.DeepEqual(f.servers, []netip.Addr{netip.MustParseAddr("10.0.0.1")}) {
		t.Fatalf("%+v %v", f, w)
	}
}
