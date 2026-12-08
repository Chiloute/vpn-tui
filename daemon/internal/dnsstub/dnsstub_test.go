package dnsstub

// The real-socket test needs to bind port 53 on 127.0.0.153; rootless:
//
//	unshare -Urn go test -count=1 ./daemon/internal/dnsstub/

import (
	"context"
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/dns/dnsmessage"
)

// In a fresh netns lo is down; best effort, a no-op elsewhere (setting it up again is harmless).
func init() {
	if l, err := netlink.LinkByName("lo"); err == nil {
		netlink.LinkSetUp(l)
	}
}

func query(t *testing.T, id uint16, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	n := dnsmessage.MustNewName(name)
	b, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parse(t *testing.T, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatal(err)
	}
	return m
}

func newStub(ups ...netip.AddrPort) *Stub {
	s := &Stub{hosts: map[string]netip.Addr{
		"box.htb": netip.MustParseAddr("10.10.11.42"), "v6.htb": netip.MustParseAddr("fd00::1")}, ups: ups}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s
}

func TestHandle(t *testing.T) {
	s := newStub()
	m := parse(t, s.Handle(query(t, 7, "BOX.htb.", dnsmessage.TypeA)))
	if m.ID != 7 || !m.Authoritative || len(m.Answers) != 1 || m.Answers[0].Header.TTL != 60 ||
		m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 10, 11, 42} {
		t.Fatalf("%+v", m)
	}
	if m = parse(t, s.Handle(query(t, 1, "box.htb.", dnsmessage.TypeAAAA))); m.RCode != 0 || len(m.Answers) != 0 {
		t.Fatalf("AAAA on v4 host: %+v", m)
	}
	if m = parse(t, s.Handle(query(t, 1, "v6.htb.", dnsmessage.TypeA))); m.RCode != 0 || len(m.Answers) != 0 {
		t.Fatalf("A on v6 host: %+v", m)
	}
	if m = parse(t, s.Handle(query(t, 1, "v6.htb.", dnsmessage.TypeAAAA))); len(m.Answers) != 1 {
		t.Fatalf("%+v", m)
	}
	if m = parse(t, s.Handle(query(t, 1, "sub.box.htb.", dnsmessage.TypeA))); m.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
		t.Fatalf("no upstream must REFUSE: %+v", m)
	}
}

func fakeUpstream(t *testing.T, spoofFirst bool) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 600)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil {
				continue
			}
			m.Response = true
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 5},
				Body: &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}}}}
			if spoofFirst {
				m.ID++
				b, _ := m.Pack()
				pc.WriteTo(b, from)
				m.ID--
			}
			b, _ := m.Pack()
			pc.WriteTo(b, from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

func TestRelayAndAntiSpoof(t *testing.T) {
	s := newStub(fakeUpstream(t, true))
	m := parse(t, s.Handle(query(t, 99, "example.org.", dnsmessage.TypeA)))
	if m.ID != 99 || len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{1, 2, 3, 4} {
		t.Fatalf("%+v", m)
	}
}

func TestRelayTimeoutServfail(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // silent upstream
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	s := newStub(netip.MustParseAddrPort(pc.LocalAddr().String()))
	start := time.Now()
	if m := parse(t, s.Handle(query(t, 3, "example.org.", dnsmessage.TypeA))); m.RCode != dnsmessage.RCodeServerFailure || time.Since(start) > 3*time.Second {
		t.Fatalf("%+v", m)
	}
}

func TestSelfExcluded(t *testing.T) {
	s, err := Start("127.0.0.1:0", nil, []netip.AddrPort{netip.MustParseAddrPort(Addr)}, nil)
	if err != nil {
		t.Skip(err)
	}
	defer s.Close()
	if len(s.ups) != 0 {
		t.Fatal("self must be excluded")
	}
	if _, err := Start("0.0.0.0:0", nil, nil, nil); err == nil {
		t.Fatal("wildcard must be refused")
	}
	if _, err := Start("192.0.2.1:53", nil, nil, nil); err == nil {
		t.Fatal("non-loopback must be refused")
	}
}

func TestFuzz(t *testing.T) {
	s := newStub()
	r := rand.New(rand.NewSource(1))
	valid := query(t, 5, "box.htb.", dnsmessage.TypeA)
	for i := 0; i < 1000; i++ {
		b := make([]byte, r.Intn(80))
		r.Read(b)
		s.Handle(b)
		v := append([]byte(nil), valid...)
		v[r.Intn(len(v))] = byte(r.Intn(256))
		s.Handle(v)
	}
}

// Real stub on 127.0.0.153:53 (UDP and TCP) queried through a custom net.Resolver.
func TestNetns(t *testing.T) {
	s, err := Start(Addr, map[string]string{"box.htb": "10.10.11.42"}, nil, nil)
	if err != nil {
		t.Skipf("cannot bind %s (run in unshare -Urn): %v", Addr, err)
	}
	defer s.Close()
	for _, nw := range []string{"udp", "tcp"} {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, nw, Addr)
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ips, err := r.LookupHost(ctx, "box.htb")
		cancel()
		if err != nil || len(ips) != 1 || ips[0] != "10.10.11.42" {
			t.Fatalf("%s: %v %v", nw, ips, err)
		}
	}
	// oversized UDP query: REFUSED, not dropped
	c, err := net.Dial("udp", Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	big := append(query(t, 42, "box.htb.", dnsmessage.TypeA), make([]byte, 600)...)
	c.Write(big)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if m := parse(t, buf[:n]); m.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("%+v", m)
	}
}

// Upstream answering TC over UDP and the full answer over TCP.
func TestRelayTCRetry(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	answer := func(req []byte, tc bool) []byte {
		var m dnsmessage.Message
		m.Unpack(req)
		m.Response, m.Truncated = true, tc
		if !tc {
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
				Body: &dnsmessage.AResource{A: [4]byte{9, 9, 9, 9}}}}
		}
		b, _ := m.Pack()
		return b
	}
	go func() {
		buf := make([]byte, 600)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(answer(buf[:n], true), from)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var l [2]byte
			io.ReadFull(c, l[:])
			req := make([]byte, binary.BigEndian.Uint16(l[:]))
			io.ReadFull(c, req)
			b := answer(req, false)
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
			c.Close()
		}
	}()
	s := newStub(netip.MustParseAddrPort(addr))
	m := parse(t, s.Handle(query(t, 11, "big.example.", dnsmessage.TypeA)))
	if m.Truncated || len(m.Answers) != 1 {
		t.Fatalf("%+v", m)
	}
}

// Relay sockets bound to a missing interface must fail closed: SERVFAIL, nothing reaches the upstream.
func TestBindFailsClosed(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	got := make(chan struct{}, 1)
	go func() {
		b := make([]byte, 600)
		if _, _, err := pc.ReadFrom(b); err == nil {
			got <- struct{}{}
		}
	}()
	s := newStub(netip.MustParseAddrPort(pc.LocalAddr().String()))
	s.dialer.Control = BindToDevice("nonexistent0")
	if m := parse(t, s.Handle(query(t, 8, "example.org.", dnsmessage.TypeA))); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("%+v", m)
	}
	select {
	case <-got:
		t.Fatal("the upstream received a packet")
	case <-time.After(300 * time.Millisecond):
	}
}

// A slow relay over TCP still returns SERVFAIL, and responses (QR=1) are never answered.
func TestTCPSlowRelayAndNoPingPong(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer silent.Close()
	s, err := Start("127.0.0.1:0", nil, []netip.AddrPort{netip.MustParseAddrPort(silent.LocalAddr().String())}, nil)
	if err != nil {
		t.Skip(err)
	}
	defer s.Close()
	c, err := net.Dial("tcp", s.tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := query(t, 21, "slow.example.", dnsmessage.TypeA)
	c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	io.ReadFull(c, b)
	if m := parse(t, b); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("%+v", m)
	}

	u, err := net.Dial("udp", s.udp.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	for _, pkt := range [][]byte{append([]byte{0, 1, 0x80, 0}, make([]byte, 600)...), append([]byte{0, 1, 0x80, 0}, make([]byte, 20)...)} {
		u.Write(pkt)
		u.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if n, err := u.Read(make([]byte, 600)); err == nil {
			t.Fatalf("answered a response packet (%d bytes)", n)
		}
	}
}
