package evidence

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func pfx(s ...string) []netip.Prefix {
	var o []netip.Prefix
	for _, x := range s {
		o = append(o, netip.MustParsePrefix(x))
	}
	return o
}

func TestBuildFilter(t *testing.T) {
	for _, c := range []struct {
		name          string
		cidrs, excl   []netip.Prefix
		want, wantErr string
	}{
		{"v4", pfx("10.0.0.0/8"), nil, "(net 10.0.0.0/8)", ""},
		{"v6", pfx("2001:db8::/32"), nil, "(net 2001:db8::/32)", ""},
		{"mixed", pfx("10.0.0.0/8", "fd00::/8"), nil, "(net 10.0.0.0/8 or net fd00::/8)", ""},
		{"excl", pfx("10.0.0.0/8", "fd00::/8"), pfx("10.1.0.0/16", "fd00:1::/32"),
			"(net 10.0.0.0/8 or net fd00::/8) and not (net 10.1.0.0/16 or net fd00:1::/32)", ""},
		{"empty", nil, pfx("10.0.0.0/8"), "", "empty scope"},
		{"noncanonical", []netip.Prefix{netip.MustParsePrefix("10.0.0.1/8")}, nil, "", "non-canonical"},
		{"invalid", []netip.Prefix{{}}, nil, "", "invalid"},
		{"4in6", pfx("::ffff:10.0.0.0/104"), nil, "", "invalid"},
		{"badexcl", pfx("10.0.0.0/8"), []netip.Prefix{netip.MustParsePrefix("10.1.0.1/16")}, "", "non-canonical"},
	} {
		got, err := BuildFilter(c.cidrs, c.excl)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err = %v, want %q", c.name, err, c.wantErr)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v; want %q", c.name, got, err, c.want)
		}
	}
}

func TestArgs(t *testing.T) {
	o := Opts{Kind: "scope", Iface: "vpntui0", CIDRs: pfx("10.0.0.0/8"), Exclude: pfx("10.1.0.0/16"), Dir: "/var/x", RotateSec: 900, RotateMB: 100}
	got, err := Args(o)
	want := []string{"-i", "vpntui0", "-n", "-U", "-Z", "root", "-s", "256", "-G", "900", "-C", "100", "-w", "/var/x/scope-%Y%m%dT%H%M%S.pcap",
		"(net 10.0.0.0/8) and not (net 10.1.0.0/16)"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("scope: %q, %v", got, err)
	}
	o.Kind, o.Full = "blocked", true
	got, err = Args(o)
	want = []string{"-i", "nflog:7351", "-n", "-U", "-Z", "root", "-s", "0", "-G", "900", "-C", "100", "-w", "/var/x/blocked-%Y%m%dT%H%M%S.pcap"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("blocked: %q, %v", got, err)
	}
	for _, bad := range []Opts{
		{Kind: "scope", Iface: "v", CIDRs: o.CIDRs, Dir: "rel", RotateSec: 1, RotateMB: 1},
		{Kind: "scope", Iface: "v", CIDRs: o.CIDRs, Dir: "/a/../b", RotateSec: 1, RotateMB: 1},
		{Kind: "scope", Iface: "v", CIDRs: o.CIDRs, Dir: "/a/%Y", RotateSec: 1, RotateMB: 1},
		{Kind: "scope", Iface: "v;x", CIDRs: o.CIDRs, Dir: "/a", RotateSec: 1, RotateMB: 1},
		{Kind: "scope", Iface: "v", Dir: "/a", RotateSec: 1, RotateMB: 1},
		{Kind: "scope", Iface: "v", CIDRs: o.CIDRs, Dir: "/a", RotateMB: 1},
		{Kind: "x", Dir: "/a", RotateSec: 1, RotateMB: 1},
	} {
		if _, err := Args(bad); err == nil {
			t.Errorf("Args(%+v) accepted", bad)
		}
	}
}

func fake(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tcpdump")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func fast(t *testing.T) {
	ps, bb, mb, sg := pollEvery, baseBack, maxBack, stopGrace
	pollEvery, baseBack, maxBack, stopGrace = 10*time.Millisecond, 10*time.Millisecond, 40*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { pollEvery, baseBack, maxBack, stopGrace = ps, bb, mb, sg })
}

func priv(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func newCap(t *testing.T, bin string, onErr func(string)) (*Capture, string) {
	t.Helper()
	dir := priv(t)
	cp, err := New(Config{Bin: bin, Iface: "vpntui0", CIDRs: pfx("10.0.0.0/8"), Dir: dir, RotateMinutes: 1, RotateMB: 1, OnError: onErr})
	if err != nil {
		t.Fatal(err)
	}
	return cp, dir
}

func touch(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func recv(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case p, ok := <-ch:
		if !ok {
			return ""
		}
		return filepath.Base(p)
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for Closed")
	}
	return ""
}

func TestClosedDetection(t *testing.T) {
	fast(t)
	cp, dir := newCap(t, fake(t, "exec sleep 60"), nil)
	if err := cp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	touch(t, dir, "scope-20260101T000000.pcap")
	touch(t, dir, "scope-20260101T000000.pcap1") // -C suffix: newer than the bare name
	touch(t, dir, "blocked-20260101T000000.pcap")
	touch(t, dir, "scope.pcap") // ignored
	if g := recv(t, cp.Closed()); g != "scope-20260101T000000.pcap" {
		t.Fatalf("first closed = %q", g)
	}
	select {
	case p := <-cp.Closed():
		t.Fatalf("unexpected closed %q while still newest", p)
	case <-time.After(100 * time.Millisecond):
	}
	touch(t, dir, "scope-20260101T001500.pcap")
	if g := recv(t, cp.Closed()); g != "scope-20260101T000000.pcap1" {
		t.Fatalf("second closed = %q", g)
	}
	cp.Stop()
	cp.Stop()
	var rest []string
	for p := range cp.Closed() { // no duplicates, flush of the newest of each kind
		rest = append(rest, filepath.Base(p))
	}
	if len(rest) != 2 {
		t.Fatalf("rest = %v", rest)
	}
	<-cp.Dead()
}

func TestRestartWithBackoff(t *testing.T) {
	fast(t)
	runs := filepath.Join(t.TempDir(), "runs")
	var mu sync.Mutex
	var errs []string
	cp, _ := newCap(t, fake(t, "echo x >> "+runs+"\nexit 1"), func(m string) { mu.Lock(); errs = append(errs, m); mu.Unlock() })
	if err := cp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		b, _ := os.ReadFile(runs)
		if strings.Count(string(b), "x") >= 6 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not restarted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cp.Stop()
	mu.Lock()
	defer mu.Unlock()
	if len(errs) < 4 || !strings.Contains(errs[0], "exited") {
		t.Fatalf("errs = %v", errs)
	}
}

func TestStopEscalatesToKill(t *testing.T) {
	fast(t)
	ready := filepath.Join(t.TempDir(), "ready")
	cp, _ := newCap(t, fake(t, "trap '' TERM\necho $$ >> "+ready+"\nwhile :; do sleep 0.05; done"), nil)
	if err := cp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	for {
		if b, _ := os.ReadFile(ready); strings.Count(string(b), "\n") >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	cp.Stop()
	if d := time.Since(start); d < stopGrace {
		t.Fatalf("stopped in %v, before the grace period", d)
	}
	b, _ := os.ReadFile(ready)
	for _, f := range strings.Fields(string(b)) {
		pid := 0
		for _, c := range f {
			pid = pid*10 + int(c-'0')
		}
		if syscall.Kill(pid, 0) == nil {
			// zombie reaped by Wait; a live pid means the kill failed
			t.Errorf("process %d still alive", pid)
		}
	}
}

func TestStartFailure(t *testing.T) {
	cp, _ := newCap(t, "/nonexistent/tcpdump", nil)
	if err := cp.Start(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	<-cp.Dead()
}

func TestStartRefusesOpenDir(t *testing.T) {
	cp, dir := newCap(t, fake(t, "exec sleep 60"), nil)
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := cp.Start(context.Background()); err == nil {
		t.Fatal("group-readable dir accepted")
	}
	cp, _ = newCap(t, fake(t, "exec sleep 60"), nil)
	cp.c.Dir = filepath.Join(priv(t), "missing")
	if err := cp.Start(context.Background()); err == nil {
		t.Fatal("missing dir accepted")
	}
}

func TestStopNotBlockedByConsumer(t *testing.T) {
	fast(t)
	cp, dir := newCap(t, fake(t, "exec sleep 60"), nil)
	if err := cp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ { // more than any channel buffer, and nobody reads
		touch(t, dir, "scope-20260101T0000"+string(rune('0'+i/100))+string(rune('0'+i/10%10))+".pcap"+string(rune('0'+i%10)))
	}
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	cp.Stop()
	if d := time.Since(start); d > stopGrace+time.Second {
		t.Fatalf("Stop blocked %v", d)
	}
	n := 0
	for range cp.Closed() { // nothing was dropped
		n++
	}
	if n != 200 {
		t.Fatalf("got %d paths, want 200", n)
	}
}

// Runs the real tcpdump on a dummy interface in a private user+net namespace. Skipped without tcpdump,
// ip, or the right to create the namespaces. Point VPNTUI_TCPDUMP at a binary that is not in PATH.
func TestRealTcpdump(t *testing.T) {
	bin := os.Getenv("VPNTUI_TCPDUMP")
	if bin == "" {
		bin, _ = exec.LookPath("tcpdump")
	}
	if os.Getenv("VPNTUI_EVI_CHILD") == "" {
		if bin == "" {
			t.Skip("tcpdump absent")
		}
		c := exec.Command("/proc/self/exe", "-test.run=^TestRealTcpdump$", "-test.v")
		c.Env = append(os.Environ(), "VPNTUI_EVI_CHILD=1", "VPNTUI_TCPDUMP="+bin)
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
		out, err := c.CombinedOutput()
		if strings.Contains(string(out), "SKIP:") {
			t.Skipf("child skipped:\n%s", out)
		}
		if err != nil {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return
	}
	for _, a := range [][]string{{"link", "add", "d0", "type", "dummy"}, {"addr", "add", "10.9.0.1/24", "dev", "d0"}, {"link", "set", "d0", "up"}} {
		if out, err := exec.Command("ip", a...).CombinedOutput(); err != nil {
			t.Skipf("namespace setup: %v %s", err, out)
		}
	}
	fast(t)
	// -Z root needs setgroups, which a single-id user namespace forbids: strip it for this test only.
	bin = fake(t, `for a; do case "$a" in -Z|root) ;; *) set -- "$@" "$a" ;; esac; shift; done; exec `+bin+` "$@"`)
	dir := priv(t)
	cp, err := New(Config{Bin: bin, Iface: "d0", CIDRs: pfx("10.9.0.0/24"), Dir: dir, RotateMinutes: 1, RotateMB: 100,
		rotateSec: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("udp", "10.9.0.2:9")
	if err != nil {
		t.Fatal(err)
	}
	stop := time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(stop) {
		conn.Write([]byte("ping"))
		time.Sleep(100 * time.Millisecond)
	}
	first := recv(t, cp.Closed())
	if !strings.HasPrefix(first, "scope-") {
		t.Fatalf("first closed = %q", first)
	}
	if fi, err := os.Stat(filepath.Join(dir, first)); err != nil || fi.Size() < 24 {
		t.Fatalf("closed file: %v %v", fi, err)
	}
	cp.Stop()
	n := 1
	for p := range cp.Closed() {
		if strings.HasPrefix(filepath.Base(p), "scope-") {
			n++
		}
	}
	if n < 2 {
		t.Fatalf("only %d scope files", n)
	}
}
