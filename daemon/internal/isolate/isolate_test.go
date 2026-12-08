package isolate

// Rootless: unshare -Urn go test -count=1 ./daemon/internal/isolate/
// Skipped without CAP_NET_ADMIN / CAP_SYS_ADMIN (a user namespace provides both).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// TestMain re-executes the tests in a network namespace of their own when it can: packages run in
// parallel and would otherwise share the interfaces (tun0...) of `unshare -Urn go test ./...`.
func TestMain(m *testing.M) {
	if os.Getenv("VPNTUI_PRIVATE_NETNS") == "" {
		c := exec.Command("/proc/self/exe", os.Args[1:]...)
		c.Env = append(os.Environ(), "VPNTUI_PRIVATE_NETNS=1")
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		if err := c.Start(); err == nil {
			if err := c.Wait(); err != nil {
				if ee, ok := err.(*exec.ExitError); ok {
					os.Exit(ee.ExitCode())
				}
				os.Exit(1)
			}
			os.Exit(0)
		} // no right to create a namespace: run here, the tests skip without the capabilities
	}
	os.Exit(m.Run())
}

// mountNS returns a private mount namespace standing for the host one, kept alive by a parked thread.
func mountNS(t *testing.T) string {
	t.Helper()
	ready, stop := make(chan string), make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer close(ready)
		if unix.Unshare(unix.CLONE_NEWNS) != nil || unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "") != nil {
			return
		}
		ready <- fmt.Sprintf("/proc/%d/task/%d/ns/mnt", os.Getpid(), unix.Gettid())
		<-stop
	}()
	p, ok := <-ready
	if !ok {
		t.Skip("cannot create a mount namespace (run in unshare -Urn)")
	}
	t.Cleanup(func() { close(stop) })
	return p
}

func sysctl(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func sysctl6(t *testing.T, n string) string {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + n + "/disable_ipv6")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestInNSStaysOnThread(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cur, err := netns.Get()
	if err != nil {
		t.Skip(err)
	}
	defer cur.Close()
	tid := unix.Gettid()
	if err := inNS(cur, func() error {
		if unix.Gettid() != tid {
			t.Error("inNS moved to another thread: its /proc/sys view would be the sandbox's")
		}
		return nil
	}); err != nil {
		t.Skipf("cannot enter a namespace (run in unshare -Urn): %v", err)
	}
}

func TestSetupTeardown(t *testing.T) {
	d := t.TempDir()
	i := &Isolator{NetnsDir: filepath.Join(d, "run"), EtcDir: filepath.Join(d, "etc"), MntNS: mountNS(t)}
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0"}}); err != nil {
		t.Skipf("dummy: %v", err)
	}
	tun, _ := netlink.LinkByName("tun0")
	defer netlink.LinkDel(tun)
	netlink.LinkSetUp(tun)
	before := sysctl(t, "ip_forward")

	if err := i.Teardown(); err != nil { // nothing there: no-op
		t.Fatal(err)
	}
	for range 2 { // idempotent
		if err := i.Setup("tun0", []string{"10.0.0.1", "fe80::1", "1.1.1.1\nnameserver 6.6.6.6", "10.0.0.2"}); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(i.etc(), "resolv.conf")); !strings.HasSuffix(string(b), "nameserver 10.0.0.1\nnameserver 10.0.0.2\n") || strings.Contains(string(b), "6.6.6.6") || strings.Contains(string(b), "fe80") {
		t.Errorf("resolv.conf: %q", b)
	}
	if sysctl(t, "conf/vpte0/forwarding") != "1" || sysctl(t, "conf/tun0/forwarding") != "1" {
		t.Error("forwarding not enabled on vpte0/tun0")
	}
	if got := sysctl(t, "ip_forward"); got != before || sysctl(t, "conf/all/forwarding") != before {
		t.Errorf("global forwarding changed: %s -> %s", before, got)
	}
	err := i.inHost(func() error {
		h, err := netns.GetFromPath(i.path())
		if err != nil {
			return err
		}
		defer h.Close()
		nh, err := netlink.NewHandleAt(h)
		if err != nil {
			return err
		}
		defer nh.Close()
		l, err := nh.LinkByName(PeerIface)
		if err != nil {
			return err
		}
		as, _ := nh.AddrList(l, netlink.FAMILY_V4)
		rs, _ := nh.RouteList(l, netlink.FAMILY_V4)
		if len(as) != 1 || as[0].IPNet.String() != peerCIDR || l.Attrs().Flags&unix.IFF_UP == 0 {
			t.Errorf("peer addrs %v flags %v", as, l.Attrs().Flags)
		}
		var def bool
		for _, r := range rs {
			def = def || (r.Dst == nil || r.Dst.String() == "0.0.0.0/0") && r.Gw.String() == "10.231.0.1"
		}
		if !def {
			t.Errorf("no default route via 10.231.0.1: %v", rs)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// no IPv6 on the host end, nor inside
	if sysctl6(t, "vpte0") != "1" {
		t.Error("IPv6 still enabled on vpte0")
	}
	err = i.inHost(func() error {
		h, err := netns.GetFromPath(i.path())
		if err != nil {
			return err
		}
		defer h.Close()
		return inNS(h, func() error {
			if sysctl6(t, "all") != "1" || sysctl6(t, PeerIface) != "1" {
				t.Error("IPv6 still enabled in the namespace")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(i.etc(), "resolv.conf")); len(b) == 0 {
		t.Fatal("no resolv.conf")
	}

	// a teardown whose mount-namespace part fails still cuts the veth and the forwarding, and says so
	bad := &Isolator{NetnsDir: i.NetnsDir, EtcDir: i.EtcDir, MntNS: "/nonexistent/mnt", tun: "tun0"}
	if err := bad.Teardown(); err == nil {
		t.Error("failing teardown reported no error")
	}
	if _, err := netlink.LinkByName(HostIface); err == nil {
		t.Error("vpte0 survived a failing teardown")
	}
	if sysctl(t, "conf/tun0/forwarding") != "0" {
		t.Error("tunnel forwarding survived a failing teardown")
	}
	if bad.tun != "" {
		t.Error("tunnel not forgotten after teardown")
	}
	for range 2 {
		if err := i.Teardown(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := netlink.LinkByName(HostIface); err == nil {
		t.Error("vpte0 still there")
	}
	for _, p := range []string{i.path(), i.etc()} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s still there", p)
		}
	}

	// a tunnel that already forwarded (routed setup) keeps doing so after the teardown
	l, _ := netlink.LinkByName("tun0")
	if err := setForwarding(l.Attrs().Index, true); err != nil {
		t.Fatal(err)
	}
	if err := i.Setup("tun0", nil); err != nil {
		t.Fatal(err)
	}
	if err := i.Teardown(); err != nil {
		t.Fatal(err)
	}
	if sysctl(t, "conf/tun0/forwarding") != "1" {
		t.Error("previous forwarding of the tunnel not restored")
	}
}
