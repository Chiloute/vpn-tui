// Package nft builds the kill switch ruleset (pure) and applies it atomically
// through netlink, only ever touching the table "inet vpn_tui".
package nft

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Chiloute/vpn-tui/daemon/internal/evidence"
	"github.com/Chiloute/vpn-tui/daemon/internal/state"
)

// Named counters (objects of the table) bumped in front of the blocked-attempt drops under evidence.
const (
	CounterBlockedScope     = "ev_blocked_scope"
	CounterBlockedForbidden = "ev_blocked_forbidden"
)

// Log is an NFLOG statement.
type Log struct {
	Group   uint16
	Snaplen uint32 // 0: attribute omitted, the nflog instance copy_range (tcpdump -s 0) decides: whole packet
}

// Mode selects the ruleset flavour.
type Mode int

const (
	Armed  Mode = iota // tunnel up: scope only reachable through the tunnel
	Locked             // tunnel down/unknown: only lo and VPN endpoints
	// LockedResolve is Locked plus DNS (udp/tcp 53) for uid 0 only, so the
	// daemon can resolve a hostname to switch profile.
	LockedResolve
)

// TableName is the only table this package ever touches.
const TableName = "vpn_tui"

// Rule is the single intermediate representation: every non-zero field is a
// match (ANDed, rendered in this order), Drop selects the verdict.
type Rule struct {
	Iif      string         // iifname "<Iif>"
	Oif      string         // oifname "<Oif>"
	CtNew    bool           // ct state invalid,new (never replies of established flows)
	IPv6Only bool           // meta nfproto ipv6
	Daddr    []netip.Prefix // ip/ip6 daddr { set } (single family)
	NotDaddr []netip.Prefix // ip/ip6 daddr != { set } (same family as Daddr)
	Host     netip.Addr     // ip/ip6 daddr <addr>
	SkUID    *uint32        // meta skuid <uid> (output chain only)
	Proto    string         // "udp" | "tcp"; requires Ports
	Ports    []int          // <proto> dport <port | { ports }>
	Counter  string         // counter name "<Counter>" (named object of the table)
	Log      *Log           // log group G snaplen N; a rule with Counter/Log has no verdict
	Drop     bool
	Masq     bool // verdict masquerade (postrouting nat chain)
}

// Input and Post are optional chains (empty: not emitted). Input only carries the
// exec namespace isolation; Post is the nat postrouting chain.
type Ruleset struct {
	Output, Forward, Input, Post []Rule
	Counters                     []string // named counter objects, sorted
}

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.@:-]{1,15}$`)

func accept(r Rule) Rule { return r }
func drop(r Rule) Rule   { r.Drop = true; return r }

// withEvidence puts in front of each drop of l a rule with the same match that counts and logs, then continues.
func withEvidence(l []Rule, counter string, lg *Log) []Rule {
	var out []Rule
	for _, r := range l {
		e := r
		e.Drop, e.Counter, e.Log = false, counter, lg
		out = append(out, e, r)
	}
	return out
}

// normalize sorts, dedups and drops prefixes covered by another one.
func normalize(ps []netip.Prefix) []netip.Prefix {
	ps = slices.Clone(ps)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	var out []netip.Prefix
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Overlaps(p) { // sorted: previous one is the wider
			continue
		}
		out = append(out, p)
	}
	return out
}

func parsePrefixes(what string, l []string) (v4, v6 []netip.Prefix, err error) {
	for _, c := range l {
		p, err := netip.ParsePrefix(c)
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return nil, nil, fmt.Errorf("nft: %s : invalid CIDR %q", what, c)
		}
		if p = p.Masked(); p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return normalize(v4), normalize(v6), nil
}

// Build is pure: it validates the spec and returns the ruleset, no I/O.
func Build(s state.Spec, m Mode) (Ruleset, error) {
	if s.Profile == nil {
		return Ruleset{}, errors.New("nft: missing profile")
	}
	if m < Armed || m > LockedResolve {
		return Ruleset{}, errors.New("nft: unknown mode")
	}
	var eps []Rule
	for _, e := range s.Endpoints {
		ip := e.IP.Unmap()
		if !ip.IsValid() || ip.Zone() != "" || e.Port < 1 || e.Port > 65535 || (e.Proto != "udp" && e.Proto != "tcp") {
			return Ruleset{}, fmt.Errorf("nft: invalid endpoint %v", e)
		}
		eps = append(eps, accept(Rule{Host: ip, Proto: e.Proto, Ports: []int{e.Port}}))
	}
	lo := accept(Rule{Oif: "lo"})
	sc := s.Profile.Scope
	f4, f6, err := parsePrefixes("scope.forbidden", sc.Forbidden)
	if err != nil {
		return Ruleset{}, err
	}
	var lg *Log
	var counters []string
	if ev := s.Profile.Evidence; ev.Enabled {
		lg = &Log{Group: evidence.NflogGroup, Snaplen: 256}
		if ev.FullPayload {
			lg.Snaplen = 0
		}
	}
	var forb []Rule // forbidden hosts, dropped even through the tunnel
	if len(f4) > 0 {
		forb = append(forb, drop(Rule{Daddr: f4}))
	}
	if len(f6) > 0 {
		forb = append(forb, drop(Rule{Daddr: f6}))
	}
	if lg != nil && len(forb) > 0 {
		forb = withEvidence(forb, CounterBlockedForbidden, lg)
		counters = append(counters, CounterBlockedForbidden)
	}
	// Choice: forbidden is evaluated before the endpoints, except for an endpoint
	// whose IP lies inside forbidden: it is accepted first, otherwise the VPN
	// could never connect (the operator's explicit endpoint wins).
	var exempt []Rule
	if len(forb) > 0 {
		rest := eps[:0:0]
		for i, e := range s.Endpoints {
			if slices.ContainsFunc(append(slices.Clone(f4), f6...), func(p netip.Prefix) bool { return p.Contains(e.IP.Unmap()) }) {
				exempt = append(exempt, eps[i])
			} else {
				rest = append(rest, eps[i])
			}
		}
		eps = rest
	}
	head := slices.Concat([]Rule{lo}, exempt, forb)
	if s.ExecIface != "" && !ifaceRe.MatchString(s.ExecIface) {
		return Ruleset{}, fmt.Errorf("nft: invalid exec interface %q", s.ExecIface)
	}

	if m != Armed {
		out := slices.Concat(head, eps)
		if m == LockedResolve {
			zero := uint32(0)
			out = append(out, accept(Rule{SkUID: &zero, Proto: "udp", Ports: []int{53}}),
				accept(Rule{SkUID: &zero, Proto: "tcp", Ports: []int{53}}))
		}
		rs := Ruleset{Output: append(out, drop(Rule{})), Forward: slices.Concat(forb, []Rule{drop(Rule{})}), Counters: counters}
		if x := s.ExecIface; x != "" { // explicit: the exec namespace never goes anywhere nor reaches the host
			rs.Forward = slices.Concat(forb, []Rule{drop(Rule{Iif: x}), drop(Rule{})})
			rs.Input = []Rule{drop(Rule{Iif: x})}
		}
		return rs, nil
	}

	if !ifaceRe.MatchString(s.Iface) {
		return Ruleset{}, fmt.Errorf("nft: invalid interface %q (armed without tunnel forbidden)", s.Iface)
	}
	k := s.Profile.Killswitch
	s4, s6, err := parsePrefixes("scope.cidrs", sc.CIDRs)
	if err != nil {
		return Ruleset{}, err
	}
	x4, x6, err := parsePrefixes("scope.exclude", sc.Exclude)
	if err != nil {
		return Ruleset{}, err
	}
	var common []Rule // scope, shared by output and forward
	if len(s4) > 0 {
		common = append(common, drop(Rule{Daddr: s4, NotDaddr: x4}))
	}
	if len(s6) > 0 {
		common = append(common, drop(Rule{Daddr: s6, NotDaddr: x6}))
	}
	if lg != nil && len(common) > 0 {
		common = withEvidence(common, CounterBlockedScope, lg)
		counters = append(counters, CounterBlockedScope)
	}
	tun := accept(Rule{Oif: s.Iface})

	out := slices.Concat(head, []Rule{tun}, eps, common)
	var xfwd, xin, xpost []Rule // exec namespace: out through the tunnel only, never to the host
	if x := s.ExecIface; x != "" {
		// IPv6 never goes out: the namespace has none, and a stray packet must not be routed either.
		xfwd = []Rule{drop(Rule{Iif: x, IPv6Only: true}), accept(Rule{Iif: x, Oif: s.Iface}), drop(Rule{Iif: x})}
		xin = []Rule{drop(Rule{Iif: x})}
		xpost = []Rule{{Iif: x, Oif: s.Iface, Masq: true}}
	}
	// Forwarding may be on for the tunnel (exec replies): nothing may ever start a flow from it, exec or not.
	fwd := slices.Concat(forb, []Rule{drop(Rule{Iif: s.Iface, CtNew: true})}, xfwd, []Rule{tun}, common)
	if k.BlockIPv6 {
		// IPv4 DNS already leaves outside the tunnel in this mode: dropping the
		// IPv6 resolvers of resolv.conf only stalls resolvers (nmap rDNS hangs).
		if k.AllowInternet && !s.Profile.DNS.Force {
			out = append(out, accept(Rule{IPv6Only: true, Proto: "udp", Ports: []int{53}}),
				accept(Rule{IPv6Only: true, Proto: "tcp", Ports: []int{53}}))
		}
		v6 := drop(Rule{IPv6Only: true})
		out, fwd = append(out, v6), append(fwd, v6)
	}
	if s.Profile.DNS.Force {
		dns := []int{53, 853}
		out = append(out, drop(Rule{Proto: "udp", Ports: dns}), drop(Rule{Proto: "tcp", Ports: dns}))
	}
	if !k.AllowInternet {
		out, fwd = append(out, drop(Rule{})), append(fwd, drop(Rule{}))
	}
	slices.Sort(counters)
	rs := Ruleset{Output: out, Forward: fwd, Input: xin, Post: xpost, Counters: counters}
	if k.NAT {
		rs.Post = append(rs.Post, Rule{Oif: s.Iface, Masq: true})
	}
	return rs, nil
}

func ipTag(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}
	return "ip6"
}

func setStr(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

func (r Rule) String() string {
	var f []string
	if r.Iif != "" {
		f = append(f, `iifname "`+r.Iif+`"`)
	}
	if r.Oif != "" {
		f = append(f, `oifname "`+r.Oif+`"`)
	}
	if r.CtNew {
		f = append(f, "ct state invalid,new")
	}
	if r.IPv6Only {
		f = append(f, "meta nfproto ipv6")
	}
	if len(r.Daddr) > 0 {
		f = append(f, ipTag(r.Daddr[0].Addr())+" daddr "+setStr(r.Daddr))
		if len(r.NotDaddr) > 0 {
			f = append(f, ipTag(r.Daddr[0].Addr())+" daddr != "+setStr(r.NotDaddr))
		}
	}
	if r.Host.IsValid() {
		f = append(f, ipTag(r.Host)+" daddr "+r.Host.String())
	}
	if r.SkUID != nil {
		f = append(f, "meta skuid "+strconv.FormatUint(uint64(*r.SkUID), 10))
	}
	if len(r.Ports) == 1 {
		f = append(f, r.Proto+" dport "+strconv.Itoa(r.Ports[0]))
	} else if len(r.Ports) > 1 {
		p := make([]string, len(r.Ports))
		for i, n := range r.Ports {
			p[i] = strconv.Itoa(n)
		}
		f = append(f, r.Proto+" dport { "+strings.Join(p, ", ")+" }")
	}
	if r.Counter != "" {
		f = append(f, `counter name "`+r.Counter+`"`)
	}
	if r.Log != nil {
		l := "log group " + strconv.Itoa(int(r.Log.Group))
		if r.Log.Snaplen > 0 {
			l += " snaplen " + strconv.Itoa(int(r.Log.Snaplen))
		}
		f = append(f, l)
	}
	if r.Masq {
		f = append(f, "masquerade")
	} else if r.Log != nil {
	} else if r.Drop {
		f = append(f, "drop")
	} else {
		f = append(f, "accept")
	}
	return strings.Join(f, " ")
}

// Render returns the complete `nft -f` text of the table, deterministic.
func (r Ruleset) Render() string {
	var b strings.Builder
	b.WriteString("table inet " + TableName + " {\n")
	for _, n := range r.Counters {
		b.WriteString("\tcounter " + n + " {\n\t\tpackets 0 bytes 0\n\t}\n")
	}
	for _, c := range []struct {
		name  string
		rules []Rule
	}{{"output", r.Output}, {"forward", r.Forward}, {"input", r.Input}, {"postrouting", r.Post}} {
		if len(c.rules) == 0 && c.name != "output" && c.name != "forward" {
			continue
		}
		if c.name == "postrouting" {
			b.WriteString("\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
		} else {
			fmt.Fprintf(&b, "\tchain %s {\n\t\ttype filter hook %s priority filter - 10; policy accept;\n", c.name, c.name)
		}
		for _, ru := range c.rules {
			b.WriteString("\t\t" + ru.String() + "\n")
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}
