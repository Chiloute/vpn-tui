package netinfo

// Rootless: unshare -Urn go test -count=1 ./daemon/internal/netinfo/

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

func dummy(t *testing.T, name, addr string) netlink.Link {
	t.Helper()
	la := netlink.NewLinkAttrs()
	la.Name = name
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: la}); err != nil {
		t.Skipf("no CAP_NET_ADMIN: %v", err)
	}
	l, _ := netlink.LinkByName(name)
	t.Cleanup(func() { netlink.LinkDel(l) })
	a, _ := netlink.ParseAddr(addr)
	if err := netlink.AddrAdd(l, a); err != nil {
		t.Fatal(err)
	}
	netlink.LinkSetUp(l)
	return l
}

func TestRouteLeaksAndWatch(t *testing.T) {
	tun := dummy(t, "nitun0", "10.90.0.1/24")
	oth := dummy(t, "niotr0", "10.91.0.1/24")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := WatchRoutes(ctx)
	time.Sleep(100 * time.Millisecond)
	add := func(l netlink.Link, dst string) {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: ipn(dst), Scope: netlink.SCOPE_LINK}); err != nil {
			t.Fatal(err)
		}
	}
	add(tun, "10.50.0.0/24")
	select {
	case <-w:
	case <-time.After(3 * time.Second):
		t.Fatal("WatchRoutes did not signal")
	}
	add(oth, "10.60.0.0/24")
	ps := []netip.Prefix{netip.MustParsePrefix("10.50.0.0/24"), netip.MustParsePrefix("10.60.0.0/24")}
	got := RouteLeaks(ps, "nitun0")
	if len(got) != 1 || got[0].Prefix != ps[1] || got[0].Via != "niotr0" {
		t.Fatalf("leaks = %v", got)
	}
	cancel()
	for range w { // drain until closed
	}
}

func TestStatsIPv6(t *testing.T) {
	dummy(t, "nist0", "fd00::1/64")
	if _, _, err := LinkStats("nist0"); err != nil {
		t.Fatal(err)
	}
	// IPv6 may be disabled in the netns; only assert when the address stuck.
	if ip, err := IPv6("nist0"); err == nil && ip.String() != "fd00::1" {
		t.Fatalf("IPv6 = %v", ip)
	}
}
