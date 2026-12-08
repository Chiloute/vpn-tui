package evidence

// Connection log (layer A): one line per conntrack flow, from ctnetlink events or, failing that,
// from a 1 s poll of the table. No packet content is read.

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// FlowTuple is the flow part of a Line.
type FlowTuple struct {
	Proto        string `json:"proto"`
	Src          string `json:"src"`
	Sport        uint16 `json:"sport"`
	Dst          string `json:"dst"`
	Dport        uint16 `json:"dport"`
	PacketsOrig  uint64 `json:"packets_orig"`
	BytesOrig    uint64 `json:"bytes_orig"`
	PacketsReply uint64 `json:"packets_reply"`
	BytesReply   uint64 `json:"bytes_reply"`
}

// BlockedDelta is the counter part of a "blocked" Line.
type BlockedDelta struct {
	Counter string `json:"counter"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// Line is one JSONL record. Event is start, end, blocked or note.
type Line struct {
	T     string `json:"t,omitempty"` // RFC3339Nano, UTC
	Event string `json:"event"`
	Msg   string `json:"msg,omitempty"`
	// Resync marks start/end lines inferred from a table snapshot after lost events.
	Resync bool `json:"resync,omitempty"`
	*FlowTuple
	*BlockedDelta
}

// FlowOpts configures a FlowLog. Writer is called from one goroutine at a time.
type FlowOpts struct {
	Scope, Exclude []netip.Prefix
	LHOST4, LHOST6 netip.Addr
	Writer         func(Line)

	forcePoll bool // tests: skip the event subscription
}

// FlowLog follows conntrack and writes start/end lines.
type FlowLog struct {
	o      FlowOpts
	cancel context.CancelFunc
	done   chan struct{}
	source string
	noted  bool
	notes  rateNote
	open   map[ctKey]ctEntry // flows seen open by the events path
	snap   func() (map[ctKey]ctEntry, error)
}

// rateNote writes note lines at most once per `every`; the next one tells how many were dropped.
type rateNote struct {
	every      time.Duration
	last       time.Time
	suppressed int
	now        func() time.Time
}

func (r *rateNote) write(w func(Line), msg string) {
	now := time.Now
	if r.now != nil {
		now = r.now
	}
	if !r.last.IsZero() && now().Sub(r.last) < r.every {
		r.suppressed++
		return
	}
	r.last = now()
	if r.suppressed > 0 {
		msg += " (" + strconv.Itoa(r.suppressed) + " similar notes suppressed)"
		r.suppressed = 0
	}
	w(Line{Event: "note", Msg: msg})
}

func (f *FlowLog) note(msg string) { f.notes.write(f.o.Writer, msg) }

// Source is "events" or "polling", valid after Start.
func (f *FlowLog) Source() string { return f.source }

const (
	nfnlgrpNew     = 1 // NFNLGRP_CONNTRACK_NEW
	nfnlgrpDestroy = 3 // NFNLGRP_CONNTRACK_DESTROY
)

var (
	acctPath     = "/proc/sys/net/netfilter/nf_conntrack_acct"
	pollInterval = time.Second
)

// Start returns once the subscription (or the fallback) is in place.
func (f *FlowLog) Start(ctx context.Context, o FlowOpts) error {
	if o.Writer == nil {
		return errors.New("flow log: no writer")
	}
	f.o = o
	f.notes.every = time.Second
	f.snap = f.snapshot
	ctx, f.cancel = context.WithCancel(ctx)
	f.done = make(chan struct{})
	var sock *nl.NetlinkSocket
	if !o.forcePoll {
		var err error
		if sock, err = nl.Subscribe(unix.NETLINK_NETFILTER, nfnlgrpNew, nfnlgrpDestroy); err != nil {
			sock = nil
			f.note("conntrack events unavailable, polling: " + err.Error())
		}
	}
	f.source = "polling"
	if sock != nil {
		f.source = "events"
		f.open = map[ctKey]ctEntry{}
	}
	go func() {
		defer close(f.done)
		if sock != nil {
			go func() { <-ctx.Done(); sock.Close() }()
			f.events(ctx, sock)
			sock.Close()
		}
		if ctx.Err() == nil {
			f.poll(ctx)
		}
	}()
	return nil
}

// Stop ends the log and waits for the goroutine.
func (f *FlowLog) Stop() {
	if f.cancel != nil {
		f.cancel()
		<-f.done
	}
}

func (f *FlowLog) match(src, dst netip.Addr) bool {
	if src == f.o.LHOST4 && src.IsValid() || src == f.o.LHOST6 && src.IsValid() {
		return true
	}
	in := false
	for _, p := range f.o.Scope {
		if p.Contains(dst) {
			in = true
			break
		}
	}
	if !in {
		return false
	}
	for _, p := range f.o.Exclude {
		if p.Contains(dst) {
			return false
		}
	}
	return true
}

func (f *FlowLog) emit(event string, e *ctEntry, resync bool) {
	if !f.match(e.src, e.dst) {
		return
	}
	if event == "end" && !f.noted && e.po+e.bo+e.pr+e.br == 0 {
		if b, err := os.ReadFile(acctPath); err == nil && strings.TrimSpace(string(b)) == "0" {
			f.noted = true
			f.o.Writer(Line{Event: "note", Msg: "conntrack accounting disabled: bytes are 0"})
		}
	}
	f.o.Writer(Line{T: time.Now().UTC().Format(time.RFC3339Nano), Event: event, Resync: resync, FlowTuple: &FlowTuple{
		Proto: protoName(e.proto), Src: e.src.String(), Sport: e.sport, Dst: e.dst.String(), Dport: e.dport,
		PacketsOrig: e.po, BytesOrig: e.bo, PacketsReply: e.pr, BytesReply: e.br}})
}

// recvErr handles a receive error of the event socket and tells whether the events path must stop.
func (f *FlowLog) recvErr(ctx context.Context, err error) (stop bool) {
	switch {
	case ctx.Err() != nil:
		return true
	case errors.Is(err, syscall.EINTR):
		return false
	case errors.Is(err, syscall.ENOBUFS):
		f.note("conntrack events lost (ENOBUFS)")
		f.resync()
		return false
	}
	f.o.Writer(Line{Event: "note", Msg: "conntrack events unavailable, polling: " + err.Error()}) // never rate limited
	return true
}

// resync rebuilds the open-flows view from the table and emits what the lost events would have said.
func (f *FlowLog) resync() {
	cur, err := f.snap()
	if err != nil {
		f.note("conntrack resync failed: " + err.Error())
		return
	}
	started, ended := diffFlows(f.open, cur)
	for i := range ended {
		f.emit("end", &ended[i], true)
	}
	for i := range started {
		f.emit("start", &started[i], true)
	}
	f.open = cur
}

func (f *FlowLog) events(ctx context.Context, s *nl.NetlinkSocket) {
	for {
		msgs, _, err := s.Receive()
		if err != nil {
			if f.recvErr(ctx, err) {
				return
			}
			continue
		}
		for _, m := range msgs {
			if m.Header.Type>>8 != unix.NFNL_SUBSYS_CTNETLINK {
				continue
			}
			ev := "start"
			if m.Header.Type&0xff == nl.IPCTNL_MSG_CT_DELETE {
				ev = "end"
			} else if m.Header.Type&0xff != nl.IPCTNL_MSG_CT_NEW {
				continue
			}
			if e, ok := parseCT(m.Data); ok {
				if ev == "start" {
					f.open[e.key()] = e
				} else {
					delete(f.open, e.key())
				}
				f.emit(ev, &e, false)
			}
		}
	}
}

func (f *FlowLog) poll(ctx context.Context) {
	prev, have := f.open, f.open != nil // after a failed subscription, continue from what events saw
	if !have {
		var err error
		if prev, err = f.snapshot(); err != nil {
			f.note("conntrack snapshot failed: " + err.Error())
		}
		have = err == nil
	}
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cur, err := f.snapshot()
		if err != nil {
			f.note("conntrack snapshot failed: " + err.Error())
			continue
		}
		if have {
			started, ended := diffFlows(prev, cur)
			for i := range ended {
				f.emit("end", &ended[i], false)
			}
			for i := range started {
				f.emit("start", &started[i], false)
			}
		}
		prev, have = cur, true
	}
}

func (f *FlowLog) snapshot() (map[ctKey]ctEntry, error) {
	out := map[ctKey]ctEntry{}
	var firstErr error
	for _, fam := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
		fl, err := netlink.ConntrackTableList(netlink.ConntrackTable, fam)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, c := range fl {
			src, ok1 := netip.AddrFromSlice(c.Forward.SrcIP)
			dst, ok2 := netip.AddrFromSlice(c.Forward.DstIP)
			if !ok1 || !ok2 {
				continue
			}
			e := ctEntry{proto: c.Forward.Protocol, src: src.Unmap(), dst: dst.Unmap(), sport: c.Forward.SrcPort, dport: c.Forward.DstPort,
				po: c.Forward.Packets, bo: c.Forward.Bytes, pr: c.Reverse.Packets, br: c.Reverse.Bytes}
			if f.match(e.src, e.dst) {
				out[e.key()] = e
			}
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

type ctKey struct {
	proto        uint8
	src, dst     netip.Addr
	sport, dport uint16
}

type ctEntry struct {
	proto        uint8
	src, dst     netip.Addr
	sport, dport uint16
	po, bo       uint64 // original packets, bytes
	pr, br       uint64 // reply
}

func (e ctEntry) key() ctKey { return ctKey{e.proto, e.src, e.dst, e.sport, e.dport} }

// diffFlows: started = in cur only, ended = in prev only (with their last known counters).
func diffFlows(prev, cur map[ctKey]ctEntry) (started, ended []ctEntry) {
	for k, e := range cur {
		if _, ok := prev[k]; !ok {
			started = append(started, e)
		}
	}
	for k, e := range prev {
		if _, ok := cur[k]; !ok {
			ended = append(ended, e)
		}
	}
	return
}

func protoName(p uint8) string {
	switch p {
	case unix.IPPROTO_TCP:
		return "tcp"
	case unix.IPPROTO_UDP:
		return "udp"
	case unix.IPPROTO_ICMP:
		return "icmp"
	case unix.IPPROTO_ICMPV6:
		return "icmpv6"
	case unix.IPPROTO_SCTP:
		return "sctp"
	}
	return strconv.Itoa(int(p))
}

// nlaNext reads one netlink attribute from b with strict bounds.
func nlaNext(b []byte) (typ uint16, val, rest []byte, ok bool) {
	if len(b) < 4 {
		return
	}
	l := int(binary.NativeEndian.Uint16(b))
	if l < 4 || l > len(b) {
		return
	}
	adv := min((l+3)&^3, len(b))
	return binary.NativeEndian.Uint16(b[2:]) & 0x3fff, b[4:l], b[adv:], true
}

func forAttrs(b []byte, fn func(typ uint16, v []byte)) {
	for {
		t, v, rest, ok := nlaNext(b)
		if !ok {
			return
		}
		fn(t, v)
		b = rest
	}
}

// parseCT parses a ctnetlink message body (nfgenmsg, then attributes).
func parseCT(data []byte) (e ctEntry, ok bool) {
	if len(data) < 4 {
		return
	}
	var haveIP bool
	forAttrs(data[4:], func(t uint16, v []byte) {
		switch t {
		case nl.CTA_TUPLE_ORIG:
			haveIP = parseTuple(v, &e)
		case nl.CTA_COUNTERS_ORIG:
			e.po, e.bo = parseCounters(v)
		case nl.CTA_COUNTERS_REPLY:
			e.pr, e.br = parseCounters(v)
		}
	})
	return e, haveIP
}

func parseTuple(b []byte, e *ctEntry) (ok bool) {
	forAttrs(b, func(t uint16, v []byte) {
		switch t {
		case nl.CTA_TUPLE_IP:
			var n int
			forAttrs(v, func(t uint16, a []byte) {
				if (t == nl.CTA_IP_V4_SRC || t == nl.CTA_IP_V4_DST) && len(a) != 4 ||
					(t == nl.CTA_IP_V6_SRC || t == nl.CTA_IP_V6_DST) && len(a) != 16 {
					return
				}
				ip, _ := netip.AddrFromSlice(a)
				switch t {
				case nl.CTA_IP_V4_SRC, nl.CTA_IP_V6_SRC:
					e.src, n = ip, n|1
				case nl.CTA_IP_V4_DST, nl.CTA_IP_V6_DST:
					e.dst, n = ip, n|2
				}
			})
			ok = n == 3
		case nl.CTA_TUPLE_PROTO:
			forAttrs(v, func(t uint16, a []byte) {
				switch {
				case t == nl.CTA_PROTO_NUM && len(a) >= 1:
					e.proto = a[0]
				case t == nl.CTA_PROTO_SRC_PORT && len(a) >= 2:
					e.sport = binary.BigEndian.Uint16(a)
				case t == nl.CTA_PROTO_DST_PORT && len(a) >= 2:
					e.dport = binary.BigEndian.Uint16(a)
				}
			})
		}
	})
	return
}

func parseCounters(b []byte) (packets, bytes uint64) {
	forAttrs(b, func(t uint16, v []byte) {
		if len(v) != 8 {
			return
		}
		switch t {
		case nl.CTA_COUNTERS_PACKETS:
			packets = binary.BigEndian.Uint64(v)
		case nl.CTA_COUNTERS_BYTES:
			bytes = binary.BigEndian.Uint64(v)
		}
	})
	return
}

// BlockedOpts names the nft counters to follow in one table. Counters missing from the table are ignored.
type BlockedOpts struct {
	Family   nftables.TableFamily
	Table    string
	Counters []string
	Every    time.Duration // default 10 s
	Writer   func(Line)
}

// BlockedCounters blocks until ctx ends, writing a "blocked" line per counter that moved since the last read.
func BlockedCounters(ctx context.Context, o BlockedOpts) {
	if o.Every <= 0 {
		o.Every = 10 * time.Second
	}
	prev := map[string]BlockedDelta{}
	rl := rateNote{every: time.Minute}
	t := time.NewTicker(o.Every)
	defer t.Stop()
	for {
		cur, err := readCounters(o)
		if err != nil {
			rl.write(o.Writer, "nft counters unreadable: "+err.Error())
		}
		for _, d := range counterDeltas(prev, cur) {
			o.Writer(Line{T: time.Now().UTC().Format(time.RFC3339Nano), Event: "blocked", BlockedDelta: &d})
		}
		for k, v := range cur {
			prev[k] = v
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func readCounters(o BlockedOpts) (map[string]BlockedDelta, error) {
	out := map[string]BlockedDelta{}
	c, err := nftables.New()
	if err != nil {
		return out, err
	}
	defer c.CloseLasting()
	objs, err := c.GetObjects(&nftables.Table{Family: o.Family, Name: o.Table})
	if err != nil {
		return out, err
	}
	for _, ob := range objs {
		if co, ok := ob.(*nftables.CounterObj); ok {
			for _, n := range o.Counters {
				if n == co.Name {
					out[n] = BlockedDelta{Counter: n, Packets: co.Packets, Bytes: co.Bytes}
				}
			}
		}
	}
	return out, nil
}

// counterDeltas returns the non-zero movements; a counter that went down was reset, its value is the delta.
func counterDeltas(prev, cur map[string]BlockedDelta) (out []BlockedDelta) {
	for n, c := range cur {
		p := prev[n]
		d := BlockedDelta{Counter: n, Packets: c.Packets - p.Packets, Bytes: c.Bytes - p.Bytes}
		if c.Packets < p.Packets || c.Bytes < p.Bytes {
			d = c
		}
		if d.Packets != 0 || d.Bytes != 0 {
			out = append(out, d)
		}
	}
	return
}
