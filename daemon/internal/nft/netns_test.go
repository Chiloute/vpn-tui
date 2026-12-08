package nft

// Integration tests, rootless in a fresh user+net namespace:
//
//	unshare -Urn go test -count=1 ./daemon/internal/nft/
//
// Skipped without CAP_NET_ADMIN or without the nft binary in PATH.

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/evidence"
	"github.com/Chiloute/vpn-tui/daemon/internal/isolate"
	"github.com/Chiloute/vpn-tui/daemon/internal/state"
	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// TestMain re-executes the tests in a network namespace of their own when it can: packages run in
// parallel and would otherwise share (and keep flushing) the one table of `unshare -Urn go test ./...`.
func TestMain(m *testing.M) {
	if os.Getenv("VPNTUI_PRIVATE_NETNS") == "" {
		c := exec.Command("/proc/self/exe", os.Args[1:]...)
		c.Env = append(os.Environ(), "VPNTUI_PRIVATE_NETNS=1")
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		if err := c.Start(); err == nil {
			err = c.Wait()
			if ee, ok := err.(*exec.ExitError); ok {
				os.Exit(ee.ExitCode())
			}
			os.Exit(btoi(err != nil))
		} // no right to create a namespace: run here, the tests skip without CAP_NET_ADMIN
	}
	os.Exit(m.Run())
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func needNetns(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft absent")
	}
	if err := DeleteTable(); err != nil {
		t.Skipf("no CAP_NET_ADMIN / nftables (%v)", err)
	}
}

func nftRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("nft %v: %v\n%s", args, err, out)
	}
	return string(out)
}

var (
	handleRe = regexp.MustCompile(` # handle \d+`)
	setRe    = regexp.MustCompile(`\{ ([^}]*) \}`)
)

// norm hides cosmetic nft differences: handles, indentation, priority
// spelling and set element order.
func norm(s string) string {
	s = handleRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "priority filter - 10", "priority -10")
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		l = setRe.ReplaceAllStringFunc(l, func(m string) string {
			e := strings.Split(m[2:len(m)-2], ", ")
			slices.Sort(e)
			return "{ " + strings.Join(e, ", ") + " }"
		})
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

func TestApplyMatchesRender(t *testing.T) {
	needNetns(t)
	t.Cleanup(func() { DeleteTable() })
	nftRun(t, "add", "table", "inet", "autre")
	nftRun(t, "add", "chain", "inet", "autre", "c", "{ type filter hook input priority 0; }")
	nftRun(t, "add", "rule", "inet", "autre", "c", "counter")
	other := nftRun(t, "list", "table", "inet", "autre")

	fw := New()
	for name, c := range goldenCases() {
		t.Run(name, func(t *testing.T) {
			var err error
			switch c.m {
			case Armed:
				err = fw.Arm(c.s)
			case Locked:
				err = fw.Lock(c.s)
			default:
				err = fw.LockResolve(c.s)
			}
			if err != nil {
				t.Fatal(err)
			}
			rs, _ := Build(c.s, c.m)
			got, want := norm(nftRun(t, "list", "table", "inet", TableName)), norm(rs.Render())
			if got != want {
				t.Errorf("nft list != Render\n--- list\n%s\n--- render\n%s", got, want)
			}
			if ok, err := TableExists(); err != nil || !ok {
				t.Errorf("TableExists = %v, %v", ok, err)
			}
		})
	}
	for range 2 { // idempotent
		if err := fw.Disarm(); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := TableExists(); err != nil || ok {
		t.Errorf("TableExists after Disarm = %v, %v", ok, err)
	}
	if got := nftRun(t, "list", "table", "inet", "autre"); got != other {
		t.Errorf("other table modified:\n%s\n!=\n%s", got, other)
	}
}

func dummy(t *testing.T, name, addr string) {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Skipf("dummy: %v", err)
	}
	l, _ := netlink.LinkByName(name)
	t.Cleanup(func() { netlink.LinkDel(l) })
	a, _ := netlink.ParseAddr(addr)
	if err := netlink.AddrAdd(l, a); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
}

func udpSend(ip string) error {
	c, err := net.Dial("udp", ip+":51820")
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("x"))
	return err
}

func TestBehavior(t *testing.T) {
	needNetns(t)
	t.Cleanup(func() { DeleteTable() })
	dummy(t, "tun0", "10.10.0.1/16")   // tunnel: scope 10.10/16 reachable here
	dummy(t, "eth0", "203.0.113.1/24") // clear-text link: endpoint
	dummy(t, "eth1", "10.20.0.1/16")   // scope leak path (not the tunnel)

	s := spec(true, false, false, []string{"10.10.0.0/16", "10.20.0.0/16"}, nil, state.Endpoint{IP: netip4("203.0.113.7"), Port: 51820, Proto: "udp"})
	fw := New()
	check := func(step string, wantScope10, wantScope20, wantEP bool) {
		t.Helper()
		for ip, want := range map[string]bool{"10.10.0.5": wantScope10, "10.20.0.5": wantScope20, "203.0.113.7": wantEP} {
			if err := udpSend(ip); (err == nil) != want {
				t.Errorf("%s: send %s err=%v, want ok=%v", step, ip, err, want)
			}
		}
	}
	check("no rules", true, true, true)
	if err := fw.Lock(s); err != nil {
		t.Fatal(err)
	}
	check("locked", false, false, true)
	s.Iface = "tun0"
	if err := fw.Arm(s); err != nil {
		t.Fatal(err)
	}
	check("armed", true, false, true) // only the tunnel reaches the scope
	if err := fw.Disarm(); err != nil {
		t.Fatal(err)
	}
	check("disarmed", true, true, true)
}

func TestBehaviorIPv6DNS(t *testing.T) {
	needNetns(t)
	t.Cleanup(func() { DeleteTable() })
	dummy(t, "eth6", "198.51.100.1/24")
	e, _ := netlink.LinkByName("eth6")
	a, _ := netlink.ParseAddr("fd00::1/64") // box resolver side, outside the tunnel
	a.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(e, a); err != nil {
		t.Fatal(err)
	}
	send := func(hp string) error {
		c, err := net.Dial("udp", hp)
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.Write([]byte("x"))
		return err
	}
	s := spec(true, true, false, v4, nil, state.Endpoint{IP: netip4("203.0.113.7"), Port: 51820, Proto: "udp"})
	if err := New().Arm(s); err != nil {
		t.Fatal(err)
	}
	if err := send("[fd00::5]:53"); err != nil {
		t.Errorf("IPv6 DNS outside the tunnel blocked: %v", err)
	}
	if err := send("[fd00::5]:51820"); err == nil {
		t.Error("other IPv6 traffic outside the tunnel not blocked")
	}
	s.Profile.DNS.Force = true // forced DNS: no exception
	if err := New().Arm(s); err != nil {
		t.Fatal(err)
	}
	if err := send("[fd00::5]:53"); err == nil {
		t.Error("IPv6 DNS not blocked with dns.force")
	}
}

func TestBehaviorForbidden(t *testing.T) {
	needNetns(t)
	t.Cleanup(func() { DeleteTable() })
	dummy(t, "tun0", "10.10.0.1/16")
	s := spec(true, false, false, []string{"10.10.0.0/16"}, nil, state.Endpoint{IP: netip4("203.0.113.7"), Port: 51820, Proto: "udp"})
	s.Iface = "tun0"
	s.Profile.Scope.Forbidden = []string{"10.10.9.0/24"}
	if err := New().Arm(s); err != nil {
		t.Fatal(err)
	}
	if err := udpSend("10.10.0.5"); err != nil {
		t.Errorf("scope via tunnel blocked: %v", err)
	}
	if err := udpSend("10.10.9.5"); err == nil {
		t.Error("forbidden host reachable through the tunnel")
	}
}

func TestBehaviorLockedResolve(t *testing.T) {
	needNetns(t)
	t.Cleanup(func() { DeleteTable() })
	dummy(t, "eth0", "198.51.100.1/24")
	send := func() error {
		c, err := net.Dial("udp", "198.51.100.9:53")
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.Write([]byte("x"))
		return err
	}
	s := spec(true, false, false, v4, nil)
	if err := New().LockResolve(s); err != nil {
		t.Fatal(err)
	}
	if err := send(); err != nil { // uid 0 inside the userns
		t.Errorf("uid 0 DNS blocked: %v", err)
	}
	// Non-root case: sending from another uid needs setuid, which the one-uid
	// userns of unshare -Urn forbids; the rule is covered by the golden/list test.
	if err := New().Lock(s); err != nil {
		t.Fatal(err)
	}
	if err := send(); err == nil {
		t.Error("DNS not blocked in plain Locked")
	}
}

func TestNATChain(t *testing.T) {
	needNetns(t)
	t.Cleanup(func() { DeleteTable() })
	s := spec(true, false, false, v4, nil)
	s.Iface = "tun0"
	if err := New().Arm(s); err != nil {
		t.Fatal(err)
	}
	if got := nftRun(t, "list", "table", "inet", TableName); strings.Contains(got, "masquerade") {
		t.Errorf("nat chain without killswitch.nat:\n%s", got)
	}
	s.Profile.Killswitch.NAT = true
	if err := New().Arm(s); err != nil {
		t.Fatal(err)
	}
	if got := nftRun(t, "list", "table", "inet", TableName); !strings.Contains(got, "type nat hook postrouting") || !strings.Contains(got, `oifname "tun0" masquerade`) {
		t.Errorf("nat chain missing:\n%s", got)
	}
}

func txPackets(t *testing.T, name string) uint64 {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return l.Attrs().Statistics.TxPackets
}

// TestBehaviorExec: a child namespace wired like vpntui-exec reaches the scope through the tunnel
// only; neither the other interfaces nor the host itself are reachable from it.
func TestBehaviorExec(t *testing.T) {
	needNetns(t)
	t.Cleanup(func() { DeleteTable() })
	dummy(t, "tun0", "10.10.0.1/16")
	dummy(t, "eth0", "203.0.113.1/24")
	dummy(t, "eth1", "10.20.0.1/16")

	// the child namespace, created on a throwaway thread
	var child netns.NsHandle
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine
		origin, err := netns.Get()
		if err == nil {
			child, err = netns.New()
			if err == nil {
				err = netns.Set(origin)
			}
		}
		done <- err
	}()
	if err := <-done; err != nil {
		t.Skipf("netns: %v", err)
	}
	defer child.Close()
	if err := isolate.Wire(child, "tun0"); err != nil {
		t.Fatal(err)
	}
	defer netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: isolate.HostIface}})

	// send runs in the child namespace
	send := func(addr string) {
		res := make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			if err := netns.Set(child); err != nil {
				res <- err
				return
			}
			c, err := net.Dial("udp", addr)
			if err == nil {
				_, err = c.Write([]byte("x"))
				c.Close()
			}
			res <- err
		}()
		<-res // errors are irrelevant: what counts is what leaves the host
	}
	host, err := net.ListenPacket("udp", ":51820") // the host side: must stay unreachable
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	heard := func() bool {
		host.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, _, err := host.ReadFrom(make([]byte, 8))
		return err == nil
	}
	s := spec(true, false, false, []string{"10.10.0.0/16", "10.20.0.0/16"}, nil, state.Endpoint{IP: netip4("203.0.113.7"), Port: 51820, Proto: "udp"})
	s.Iface = "tun0"
	fw := New()
	if err := fw.Arm(s); err != nil { // control: without ExecIface the host answers its neighbour
		t.Fatal(err)
	}
	send("10.231.0.1:51820")
	if !heard() {
		t.Fatal("control: the host should hear the namespace without exec rules")
	}
	s.ExecIface = isolate.HostIface
	if err := fw.Arm(s); err != nil {
		t.Fatal(err)
	}
	tun0, eth0, eth1 := txPackets(t, "tun0"), txPackets(t, "eth0"), txPackets(t, "eth1")
	send("10.10.0.5:51820")
	if got := txPackets(t, "tun0"); got <= tun0 {
		t.Errorf("the namespace does not reach the scope through the tunnel (tx %d)", got)
	}
	for _, a := range []string{"10.20.0.5:51820", "203.0.113.7:51820", "198.51.100.9:53"} {
		send(a)
	}
	for _, a := range []string{"10.231.0.1:51820", "10.10.0.1:51820", "203.0.113.1:51820"} { // the host's own addresses
		send(a)
		if heard() {
			t.Errorf("the host heard the namespace on %s", a)
		}
	}
	if txPackets(t, "eth0") != eth0 || txPackets(t, "eth1") != eth1 {
		t.Error("the namespace left through another interface than the tunnel")
	}
	s.Profile.Scope.Forbidden = []string{"10.10.9.0/24"} // forbidden stays dropped through the tunnel
	if err := fw.Arm(s); err != nil {
		t.Fatal(err)
	}
	tun0 = txPackets(t, "tun0")
	send("10.10.9.5:51820")
	if txPackets(t, "tun0") != tun0 {
		t.Error("forbidden host reachable from the namespace")
	}
	if err := fw.Lock(s); err != nil { // locked: nothing at all
		t.Fatal(err)
	}
	send("10.10.0.5:51820")
	if txPackets(t, "tun0") != tun0 {
		t.Error("the namespace reaches the tunnel while locked")
	}
}

func counterPackets(t *testing.T, name string) (uint64, bool) {
	t.Helper()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseLasting()
	objs, err := c.GetObjects(&nftables.Table{Family: nftables.TableFamilyINet, Name: TableName})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range objs {
		if co, ok := o.(*nftables.CounterObj); ok && co.Name == name {
			return co.Packets, true
		}
	}
	return 0, false
}

// TestBehaviorEvidenceCounters: the logging rules count blocked attempts without changing any verdict.
func TestBehaviorEvidenceCounters(t *testing.T) {
	needNetns(t)
	t.Cleanup(func() { DeleteTable() })
	dummy(t, "tun0", "10.10.0.1/16")
	dummy(t, "eth1", "10.20.0.1/16")
	s := spec(true, false, false, []string{"10.10.0.0/16", "10.20.0.0/16"}, nil, state.Endpoint{IP: netip4("203.0.113.7"), Port: 51820, Proto: "udp"})
	s.Iface = "tun0"
	s.Profile.Scope.Forbidden = []string{"10.10.9.0/24"}
	for _, ev := range []bool{false, true} {
		s.Profile.Evidence.Enabled = ev
		if err := New().Arm(s); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct{ ip, counter string }{{"10.10.9.5", CounterBlockedForbidden}, {"10.20.0.5", CounterBlockedScope}} {
			before, found := counterPackets(t, c.counter)
			if found != ev {
				t.Fatalf("evidence=%v: counter %s present=%v", ev, c.counter, found)
			}
			if err := udpSend(c.ip); !errors.Is(err, syscall.EPERM) {
				t.Errorf("evidence=%v: send %s err=%v, want EPERM", ev, c.ip, err)
			}
			if after, _ := counterPackets(t, c.counter); ev && after <= before {
				t.Errorf("counter %s did not move (%d -> %d)", c.counter, before, after)
			}
		}
		if err := udpSend("10.10.0.5"); err != nil {
			t.Errorf("evidence=%v: scope via tunnel blocked: %v", ev, err)
		}
	}
}

// nflogPayload binds a raw NFLOG listener on group, runs send, and returns the length of the first packet payload.
func nflogPayload(t *testing.T, group uint16, send func()) int {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		t.Skipf("netlink netfilter socket: %v", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		t.Skip(err)
	}
	cfg := func(attr []byte) {
		m := make([]byte, 16+4, 64)
		binary.NativeEndian.PutUint16(m[4:], 4<<8|1) // NFNL_SUBSYS_ULOG, NFULNL_MSG_CONFIG
		binary.NativeEndian.PutUint16(m[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
		m[16] = unix.AF_UNSPEC
		binary.BigEndian.PutUint16(m[18:], group)
		m = append(m, attr...)
		binary.NativeEndian.PutUint32(m, uint32(len(m)))
		if _, err := unix.Write(fd, m); err != nil {
			t.Skip(err)
		}
		buf := make([]byte, 4096)
		if n, err := unix.Read(fd, buf); err != nil || n < 20 || int32(binary.NativeEndian.Uint32(buf[16:])) != 0 {
			t.Skipf("nflog config refused (%d, %v)", n, err)
		}
	}
	cfg([]byte{5, 0, 1, 0, 1, 0, 0, 0})                    // NFULA_CFG_CMD: bind
	cfg([]byte{10, 0, 2, 0, 0, 0, 0xff, 0xff, 2, 0, 0, 0}) // NFULA_CFG_MODE: copy packet, range 0xffff
	send()
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
	buf := make([]byte, 1<<16)
	n, err := unix.Read(fd, buf)
	if err != nil {
		t.Fatalf("no NFLOG packet: %v", err)
	}
	for a := buf[:n][20:]; len(a) >= 4; {
		l, ty := int(binary.NativeEndian.Uint16(a)), binary.NativeEndian.Uint16(a[2:])&0x7fff
		if ty == 9 { // NFULA_PAYLOAD
			return l - 4
		}
		if l < 4 || (l+3)&^3 > len(a) {
			break
		}
		a = a[(l+3)&^3:]
	}
	t.Fatal("NFLOG message without payload")
	return 0
}

// TestEvidenceNflogPayload: the snaplen 256 logs at most 256 bytes, full_payload delivers the whole packet.
func TestEvidenceNflogPayload(t *testing.T) {
	needNetns(t)
	t.Cleanup(func() { DeleteTable() })
	dummy(t, "tun0", "10.10.0.1/16")
	s := spec(true, false, false, []string{"10.10.0.0/16"}, nil, state.Endpoint{IP: netip4("203.0.113.7"), Port: 51820, Proto: "udp"})
	s.Iface = "tun0"
	s.Profile.Scope.Forbidden = []string{"10.10.9.0/24"}
	s.Profile.Evidence.Enabled = true
	for _, full := range []bool{false, true} {
		s.Profile.Evidence.FullPayload = full
		if err := New().Arm(s); err != nil {
			t.Fatal(err)
		}
		got := nflogPayload(t, evidence.NflogGroup, func() {
			if c, err := net.Dial("udp", "10.10.9.5:51820"); err == nil {
				c.Write(make([]byte, 600))
				c.Close()
			}
		})
		if full && got != 628 || !full && (got == 0 || got > 256) {
			t.Errorf("full=%v: payload %d bytes", full, got)
		}
	}
}
