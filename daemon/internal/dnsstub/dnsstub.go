// Package dnsstub is a tiny DNS server bound to 127.0.0.153 that answers a profile's static hosts
// (A/AAAA, authoritative, TTL 60) and relays every other name to the tunnel's upstream servers.
// It never invents an answer for a name outside hosts.
package dnsstub

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

// Addr is the fixed listen address of the stub.
const Addr = "127.0.0.153:53"

const (
	ttl         = 60
	maxUDPQuery = 512
	maxMsg      = 4096
	maxUDP      = 48
	maxTCP      = 16
	tcpIdle     = 2 * time.Second
	tcpTotal    = 10 * time.Second
	relayTime   = 2 * time.Second
)

// Self is the stub's own IP: never used as an upstream (no recursion into itself).
var Self = netip.MustParseAddr("127.0.0.153")

// Stub is a running server. Close stops it.
type Stub struct {
	hosts  map[string]netip.Addr
	ups    []netip.AddrPort
	udp    net.PacketConn
	tcp    net.Listener
	udpSem chan struct{}
	tcpSem chan struct{}
	dialer net.Dialer
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// BindToDevice returns a net.Dialer Control that binds the socket to iface (SO_BINDTODEVICE), so that
// relayed queries can only leave through it and fail closed when the link is down.
func BindToDevice(iface string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = unix.BindToDevice(int(fd), iface) }); err != nil {
			return err
		}
		return serr
	}
}

// Start listens on listen (UDP and TCP; loopback only) and serves hosts (name -> IP). Relay sockets
// get control (nil: none, for tests) as net.Dialer.Control.
func Start(listen string, hosts map[string]string, upstreams []netip.AddrPort, control func(network, address string, c syscall.RawConn) error) (*Stub, error) {
	ap, err := netip.ParseAddrPort(listen)
	if err != nil || !ap.Addr().IsLoopback() {
		return nil, errors.New("dnsstub: listen address must be a loopback IP:port")
	}
	s := &Stub{hosts: map[string]netip.Addr{}, udpSem: make(chan struct{}, maxUDP), tcpSem: make(chan struct{}, maxTCP),
		dialer: net.Dialer{Control: control}}
	for n, v := range hosts {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return nil, errors.New("dnsstub: invalid host address")
		}
		s.hosts[norm(n)] = a.Unmap()
	}
	for _, u := range upstreams {
		if u.Addr().Unmap() != Self {
			s.ups = append(s.ups, u)
		}
	}
	if s.udp, err = net.ListenPacket("udp", listen); err != nil {
		return nil, err
	}
	if s.tcp, err = net.Listen("tcp", listen); err != nil {
		s.udp.Close()
		return nil, err
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
	return s, nil
}

// Close stops the listeners and waits for in-flight queries.
func (s *Stub) Close() error {
	s.cancel()
	s.udp.Close()
	s.tcp.Close()
	s.wg.Wait()
	return nil
}

func norm(n string) string { return strings.ToLower(strings.TrimSuffix(n, ".")) }

func (s *Stub) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, maxUDPQuery+1)
	for {
		n, from, err := s.udp.ReadFrom(buf)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case s.udpSem <- struct{}{}:
		default:
			if r := rcode(buf[:n], dnsmessage.RCodeRefused); r != nil { // overloaded
				s.udp.WriteTo(r, from)
			}
			continue
		}
		req := bytes.Clone(buf[:n])
		s.wg.Add(1)
		go func() {
			defer func() { <-s.udpSem; s.wg.Done() }()
			var resp []byte
			if len(req) > maxUDPQuery {
				resp = rcode(req, dnsmessage.RCodeRefused)
			} else {
				resp = s.Handle(req)
			}
			if resp != nil {
				s.udp.WriteTo(resp, from)
			}
		}()
	}
}

func (s *Stub) serveTCP() {
	defer s.wg.Done()
	for {
		c, err := s.tcp.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case s.tcpSem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer func() { <-s.tcpSem; s.wg.Done() }()
			defer c.Close()
			stop := context.AfterFunc(s.ctx, func() { c.Close() })
			defer stop()
			end := time.Now().Add(tcpTotal)
			for {
				c.SetDeadline(end)
				if d := time.Now().Add(tcpIdle); d.Before(end) {
					c.SetDeadline(d)
				}
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(l[:]))
				if n == 0 || n > maxMsg {
					return
				}
				req := make([]byte, n)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				resp := s.Handle(req)
				if resp == nil || len(resp) > 0xffff {
					return
				}
				// fresh write deadline: a slow relay must still get its SERVFAIL through
				wd := time.Now().Add(tcpIdle)
				if wd.After(end) {
					wd = end
				}
				c.SetWriteDeadline(wd)
				if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...)); err != nil {
					return
				}
			}
		}()
	}
}

// rcode builds a header-only reply with the ID of req (nil if req has no ID).
func rcode(req []byte, rc dnsmessage.RCode) []byte {
	if len(req) < 3 || req[2]&0x80 != 0 { // too short, or QR=1: never answer a response (ping-pong)
		return nil
	}
	b, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(req), Response: true, RCode: rc}}).Pack()
	if err != nil {
		return nil
	}
	return b
}

// Handle answers one query message; nil means "send nothing". Never panics on malformed input.
func (s *Stub) Handle(req []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(req)
	if err != nil {
		return rcode(req, dnsmessage.RCodeFormatError)
	}
	if h.Response {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return rcode(req, dnsmessage.RCodeFormatError)
	}
	if h.OpCode != 0 {
		return rcode(req, dnsmessage.RCodeNotImplemented)
	}
	q := qs[0]
	name := norm(q.Name.String())
	slog.Debug("dnsstub: query", "type", q.Type.String()) // never the name (privacy)
	if ip, ok := s.hosts[name]; ok && q.Class == dnsmessage.ClassINET {
		m := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired},
			Questions: qs,
		}
		rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: ttl}
		switch {
		case q.Type == dnsmessage.TypeA && ip.Is4():
			rh.Type = dnsmessage.TypeA
			m.Answers = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.AResource{A: ip.As4()}}}
		case q.Type == dnsmessage.TypeAAAA && ip.Is6():
			rh.Type = dnsmessage.TypeAAAA
			m.Answers = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.AAAAResource{AAAA: ip.As16()}}}
		}
		b, err := m.Pack()
		if err != nil {
			return rcode(req, dnsmessage.RCodeServerFailure)
		}
		return b
	}
	if len(s.ups) == 0 {
		return rcode(req, dnsmessage.RCodeRefused)
	}
	if b := s.relay(req, h.ID, q); b != nil {
		return b
	}
	return rcode(req, dnsmessage.RCodeServerFailure)
}

// relay forwards req over UDP to the upstreams in turn within relayTime and returns the first reply
// whose ID and question match (anything else is ignored: anti-spoof).
func (s *Stub) relay(req []byte, id uint16, q dnsmessage.Question) []byte {
	ctx, cancel := context.WithTimeout(s.ctx, relayTime)
	defer cancel()
	for i, u := range s.ups {
		dl, _ := ctx.Deadline()
		slot := time.Now().Add(time.Until(dl) / time.Duration(len(s.ups)-i))
		if b := s.ask(ctx, u, slot, req, id, q); b != nil {
			return b
		}
		if ctx.Err() != nil {
			return nil
		}
	}
	return nil
}

func (s *Stub) ask(ctx context.Context, u netip.AddrPort, dl time.Time, req []byte, id uint16, q dnsmessage.Question) []byte {
	c, err := s.dialer.DialContext(ctx, "udp", u.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(dl)
	if _, err := c.Write(req); err != nil {
		return nil
	}
	buf := make([]byte, maxMsg+1)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil
		}
		if n <= maxMsg && matches(buf[:n], id, q) {
			if n >= 4 && buf[2]&0x02 != 0 { // TC: retry over TCP
				if b := s.askTCP(ctx, u, dl, req, id, q); b != nil {
					return b
				}
			}
			return bytes.Clone(buf[:n])
		}
	}
}

func matches(resp []byte, id uint16, q dnsmessage.Question) bool {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || !h.Response || h.ID != id {
		return false
	}
	rq, err := p.Question()
	return err == nil && rq.Type == q.Type && rq.Class == q.Class && strings.EqualFold(rq.Name.String(), q.Name.String())
}

func (s *Stub) askTCP(ctx context.Context, u netip.AddrPort, dl time.Time, req []byte, id uint16, q dnsmessage.Question) []byte {
	c, err := s.dialer.DialContext(ctx, "tcp", u.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(dl)
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(req))), req...)); err != nil {
		return nil
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n == 0 || n > maxMsg {
		return nil
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil || !matches(b, id, q) {
		return nil
	}
	return b
}
