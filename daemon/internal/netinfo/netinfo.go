// Package netinfo groups shared (read-only) netlink helpers.
package netinfo

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// WGTable is the full-tunnel routing table (fwmark, like wg-quick).
const WGTable = 51820

// IPv4 returns the first IPv4 address of the interface.
func IPv4(iface string) (netip.Addr, error) {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := netlink.AddrList(l, netlink.FAMILY_V4)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP.To4()); ok {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 address on %s", iface)
}

// Exists reports whether the interface exists.
func Exists(iface string) bool {
	_, err := netlink.LinkByName(iface)
	return err == nil
}

// Routes returns the routes (main and 51820 tables) whose oif is iface.
func Routes(iface string) ([]netip.Prefix, error) {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return nil, err
	}
	addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	var all []netlink.Route
	for _, t := range []int{unix.RT_TABLE_MAIN, WGTable} {
		rs, err := netlink.RouteListFiltered(netlink.FAMILY_ALL,
			&netlink.Route{LinkIndex: l.Attrs().Index, Table: t}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, err
		}
		all = append(all, rs...)
	}
	return filterRoutes(all, addrs), nil
}

var linkLocal = netip.MustParsePrefix("fe80::/64")

// filterRoutes drops fe80::/64 and the "connected" routes (proto kernel) from the interface addresses.
func filterRoutes(rs []netlink.Route, addrs []netlink.Addr) []netip.Prefix {
	own := map[netip.Prefix]bool{}
	for _, a := range addrs {
		if p, ok := toPrefix(a.IPNet, 0); ok {
			own[p.Masked()] = true
		}
	}
	var out []netip.Prefix
	for _, r := range rs {
		p, ok := toPrefix(r.Dst, r.Family)
		if !ok || p == linkLocal || (r.Protocol == unix.RTPROT_KERNEL && own[p]) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// toPrefix converts an IPNet; nil = default route of family fam.
func toPrefix(n *net.IPNet, fam int) (netip.Prefix, bool) {
	if n == nil {
		if fam == unix.AF_INET6 {
			return netip.PrefixFrom(netip.IPv6Unspecified(), 0), true
		}
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	ip, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := n.Mask.Size()
	ip = ip.Unmap()
	if ip.Is4() && len(n.Mask) == net.IPv6len {
		ones -= 96 // mask over 16 bytes
	}
	return netip.PrefixFrom(ip, ones), true
}

// WatchGone returns a channel closed when the interface disappears (or if ctx is cancelled).
func WatchGone(ctx context.Context, iface string) <-chan struct{} {
	gone := make(chan struct{})
	ch := make(chan netlink.LinkUpdate)
	done := make(chan struct{})
	if err := netlink.LinkSubscribe(ch, done); err != nil {
		close(gone)
		return gone
	}
	go func() {
		defer close(gone)
		defer close(done)
		// subscribe first, then check: no missed window
		if !Exists(iface) {
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			case u, ok := <-ch:
				if !ok || (u.Header.Type == unix.RTM_DELLINK && u.Attrs().Name == iface) {
					return
				}
			}
		}
	}()
	return gone
}

// LinkStats returns the interface's cumulative rx/tx byte counters.
func LinkStats(iface string) (rx, tx uint64, err error) {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return 0, 0, err
	}
	s := l.Attrs().Statistics
	if s == nil {
		return 0, 0, fmt.Errorf("no statistics for %s", iface)
	}
	return s.RxBytes, s.TxBytes, nil
}

// IPv6 returns the first non-link-local IPv6 address of the interface (ULA accepted).
func IPv6(iface string) (netip.Addr, error) {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := netlink.AddrList(l, netlink.FAMILY_V6)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok && !ip.Is4In6() && !ip.IsLinkLocalUnicast() {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no global IPv6 address on %s", iface)
}

// Leak is a prefix whose traffic does not leave through the expected interface.
type Leak struct {
	Prefix netip.Prefix
	Via    string // actual outgoing interface, or "unreachable"
}

// RouteLeaks returns the prefixes whose route lookup (policy rules included)
// does not go out through iface.
func RouteLeaks(prefixes []netip.Prefix, iface string) []Leak {
	var out []Leak
	for _, p := range prefixes {
		a := p.Masked().Addr()
		if p.Bits() < a.BitLen() {
			a = a.Next() // first usable address
		}
		rs, err := netlink.RouteGet(net.IP(a.AsSlice()))
		if err != nil || len(rs) == 0 {
			out = append(out, Leak{p, "unreachable"})
			continue
		}
		name := fmt.Sprint(rs[0].LinkIndex)
		if l, err := netlink.LinkByIndex(rs[0].LinkIndex); err == nil {
			name = l.Attrs().Name
		}
		if name != iface {
			out = append(out, Leak{p, name})
		}
	}
	return out
}

// WatchRoutes signals every route change; closed when ctx is cancelled.
// Also closed at once if the netlink subscription fails: callers must check ok.
func WatchRoutes(ctx context.Context) <-chan struct{} {
	out := make(chan struct{})
	ch := make(chan netlink.RouteUpdate)
	done := make(chan struct{})
	if err := netlink.RouteSubscribe(ch, done); err != nil {
		close(out)
		return out
	}
	go func() {
		defer close(out)
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-ch:
				if !ok {
					return
				}
				select {
				case out <- struct{}{}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out
}
