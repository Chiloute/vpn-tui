package evidence

// Rootless: unshare -Urn go test -count=1 -run Flow ./daemon/internal/evidence/
// Skipped without CAP_NET_ADMIN, without the nft binary (it switches conntrack on) or without ctnetlink.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
)

func flowEnv(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft absent")
	}
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	lo, err := netlink.LinkByName("lo")
	if err != nil || netlink.LinkSetUp(lo) != nil {
		t.Skipf("no CAP_NET_ADMIN (%v)", err)
	}
	d := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "evd0"}}
	if err := netlink.LinkAdd(d); err != nil && !errors.Is(err, syscall.EEXIST) {
		t.Skipf("dummy: %v", err)
	}
	a, _ := netlink.ParseAddr("192.0.2.1/24")
	netlink.AddrAdd(d, a)
	netlink.LinkSetUp(d)
	// a rule using ct is what makes the kernel track connections in this namespace
	nft := func(args ...string) {
		if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
			t.Skipf("nft %v: %v %s", args, err, out)
		}
	}
	exec.Command("nft", "delete", "table", "inet", "evt").Run()
	nft("add", "table", "inet", "evt")
	nft("add", "counter", "inet", "evt", "ev_blocked_scope")
	nft("add", "chain", "inet", "evt", "o", "{ type filter hook output priority -200; }")
	nft("add", "rule", "inet", "evt", "o", "ct", "state", "new", "counter", "name", "ev_blocked_scope")
	if _, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V4); err != nil {
		t.Skipf("no ctnetlink: %v", err)
	}
	t.Cleanup(func() { exec.Command("nft", "delete", "table", "inet", "evt").Run() })
}

func flowTraffic(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", "192.0.2.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Write([]byte("hi"))
			c.Close()
		}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	c.Read(buf)
	c.Close()
	u, err := net.ListenPacket("udp", "192.0.2.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	uc, _ := net.Dial("udp", u.LocalAddr().String())
	uc.Write([]byte("x"))
	uc.Close()
}

func runFlow(t *testing.T, force bool) {
	flowEnv(t)
	var mu sync.Mutex
	var lines []Line
	f := &FlowLog{}
	err := f.Start(context.Background(), FlowOpts{
		Scope:     []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		Writer:    func(l Line) { mu.Lock(); lines = append(lines, l); mu.Unlock() },
		forcePoll: force,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	t.Logf("source: %s", f.Source())
	if force && f.Source() != "polling" || !force && f.Source() == "polling" {
		t.Skipf("source %s (ctnetlink subscription refused)", f.Source())
	}
	time.Sleep(1200 * time.Millisecond) // polling baseline
	flowTraffic(t)
	time.Sleep(1200 * time.Millisecond)
	netlink.ConntrackTableFlush(netlink.ConntrackTable) // flows end now instead of after the TCP timeouts
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		got := map[string]bool{}
		for _, l := range lines {
			if l.FlowTuple != nil && l.Dst == "192.0.2.1" {
				got[l.Event+"/"+l.Proto] = true
			}
		}
		mu.Unlock()
		if got["start/tcp"] && got["end/tcp"] && got["start/udp"] && got["end/udp"] {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("missing events, got %v (lines %d)", got, len(lines))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestFlowEvents(t *testing.T)  { runFlow(t, false) }
func TestFlowPolling(t *testing.T) { runFlow(t, true) }

func TestFlowBlockedCounters(t *testing.T) {
	flowEnv(t)
	var mu sync.Mutex
	var lines []Line
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		BlockedCounters(ctx, BlockedOpts{Family: nftables.TableFamilyINet, Table: "evt", Every: 200 * time.Millisecond,
			Counters: []string{"ev_blocked_scope", "ev_absent"},
			Writer:   func(l Line) { mu.Lock(); lines = append(lines, l); mu.Unlock() }})
		close(done)
	}()
	time.Sleep(300 * time.Millisecond)
	flowTraffic(t)
	time.Sleep(600 * time.Millisecond)
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	var pk uint64
	for _, l := range lines {
		if l.Event != "blocked" || l.Counter != "ev_blocked_scope" {
			t.Fatalf("unexpected %+v", l)
		}
		pk += l.Packets
	}
	if pk == 0 {
		t.Fatal("no delta seen")
	}
}
