// Integration (rootless netns): nix develop -c unshare -Urn go test ./daemon/internal/driver/
// Without CAP_NET_ADMIN (or without nft) the tests are skipped.
package driver

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/netinfo"
	"github.com/Chiloute/vpn-tui/daemon/internal/nft"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
	"github.com/Chiloute/vpn-tui/daemon/internal/state"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestWatchHandshake(t *testing.T) {
	base := time.Unix(1000, 0)
	type env struct {
		clock, hs, tx atomic.Int64 // seconds / seconds (0 = none) / bytes
	}
	run := func(e *env) (<-chan struct{}, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		return watchHandshake(ctx, func() time.Time {
			if v := e.hs.Load(); v != 0 {
				return base.Add(time.Duration(v) * time.Second)
			}
			return time.Time{}
		}, func() uint64 { return uint64(e.tx.Load()) }, base, 180*time.Second, time.Millisecond,
			func() time.Time { return base.Add(time.Duration(e.clock.Load()) * time.Second) }), cancel
	}
	dies := func(dead <-chan struct{}) bool {
		select {
		case <-dead:
			return true
		case <-time.After(60 * time.Millisecond):
			return false
		}
	}
	e := &env{}
	e.tx.Store(100)
	dead, cancel := run(e)
	defer cancel()
	e.clock.Store(1000) // idle, very old, nothing sent: no drop
	if dies(dead) {
		t.Fatal("idle tunnel declared dead")
	}
	e.tx.Store(200) // data sent without a valid session
	if !dies(dead) {
		t.Fatal("traffic sent without handshake not detected")
	}

	e = &env{} // recent handshake + traffic: no drop
	e.hs.Store(900)
	e.clock.Store(1000)
	e.tx.Store(1)
	dead, cancel2 := run(e)
	defer cancel2()
	e.tx.Store(999)
	if dies(dead) {
		t.Fatal("recent handshake declared dead")
	}
	e.hs.Store(950) // new handshake: baseline reset
	e.clock.Store(1129)
	e.tx.Store(5000)
	if dies(dead) {
		t.Fatal("drop despite recent handshake")
	}
	e.clock.Store(1131) // 181s after 950, traffic sent since
	e.tx.Store(6000)
	if !dies(dead) {
		t.Fatal("stale handshake + traffic not detected")
	}
}

// TestMain re-executes the tests in a network namespace of their own when it can: packages run in
// parallel and would otherwise share the interfaces and the table of `unshare -Urn go test ./...`.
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
		} // no right to create a namespace: run here, the tests skip without CAP_NET_ADMIN
	}
	os.Exit(m.Run())
}

func needNetns(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft absent")
	}
	probe := netlink.NewLinkAttrs()
	probe.Name = "wgprobe0"
	if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: probe}); err != nil {
		t.Skipf("no CAP_NET_ADMIN/wireguard: %v", err)
	}
	pl, _ := netlink.LinkByName("wgprobe0")
	netlink.LinkDel(pl)
	nft.DeleteTable()
	t.Cleanup(func() { nft.DeleteTable() })
}

func nftList(t *testing.T) string {
	t.Helper()
	out, _ := exec.Command("nft", "list", "table", "inet", "vpn_tui").CombinedOutput()
	return string(out)
}

func waitFor(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timeout: %s", what)
}

// lab: a WireGuard "server" on the loopback of the netns and a profile pointing at it.
func lab(t *testing.T) (*profile.Store, *profile.Profile, string, wgtypes.Key, wgtypes.Key) {
	t.Helper()
	lo, _ := netlink.LinkByName("lo")
	netlink.LinkSetUp(lo)
	srvKey, _ := wgtypes.GeneratePrivateKey()
	cliKey, _ := wgtypes.GeneratePrivateKey()
	la := netlink.NewLinkAttrs()
	la.Name = "wgsrv"
	if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: la}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l, _ := netlink.LinkByName("wgsrv"); netlink.LinkDel(l) })
	wc, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wc.Close() })
	port := 51821
	_, cidr, _ := net.ParseCIDR("10.200.0.2/32")
	if err := wc.ConfigureDevice("wgsrv", wgtypes.Config{PrivateKey: &srvKey, ListenPort: &port,
		Peers: []wgtypes.PeerConfig{{PublicKey: cliKey.PublicKey(), AllowedIPs: []net.IPNet{*cidr}}}}); err != nil {
		t.Fatal(err)
	}
	l, _ := netlink.LinkByName("wgsrv")
	a, _ := netlink.ParseAddr("10.200.0.1/24")
	netlink.AddrAdd(l, a)
	netlink.LinkSetUp(l)

	conf := fmt.Sprintf("[Interface]\nPrivateKey = @keyring\nAddress = 10.200.0.2/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 10.200.0.0/24\nPersistentKeepalive = 1\n",
		srvKey.PublicKey(), port)
	st := &profile.Store{Root: t.TempDir()}
	st.Init()
	p, err := st.Import("wireguard", "wg", "wg1", conf)
	if err != nil {
		t.Fatal(err)
	}
	return st, p, cliKey.String(), srvKey, cliKey
}

func netnsManager(t *testing.T, st *profile.Store) *state.Manager {
	old := teardownDelay
	teardownDelay = 200 * time.Millisecond
	t.Cleanup(func() { teardownDelay = old })
	m := &state.Manager{
		Drivers: map[string]state.Driver{"wireguard": WireGuard{Store: st, HandshakeTimeout: 2 * time.Second, CheckEvery: 100 * time.Millisecond}},
		FW:      nft.New(), StatePath: filepath.Join(t.TempDir(), "state.json"), MarkerPath: filepath.Join(t.TempDir(), "armed.json"),
	}
	m.Sleep = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() } // no reconnection here
	m.Reconnect.MaxAttempts = 1
	t.Cleanup(func() { m.PanicOff() })
	return m
}

func TestKillSwitchNetns(t *testing.T) {
	needNetns(t)
	st, p, priv, _, cliKey := lab(t)
	m := netnsManager(t, st)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := m.Up(ctx, p, state.Secrets{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	if out := nftList(t); !strings.Contains(out, `oifname "vpntui0" accept`) {
		t.Fatalf("not armed:\n%s", out)
	}
	if s := m.Status(); s.State != state.Armed {
		t.Fatalf("%+v", s)
	}

	// the server forgets the peer: no more handshake → Dead → lock
	wc, _ := wgctrl.New()
	defer wc.Close()
	if err := wc.ConfigureDevice("wgsrv", wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: cliKey.PublicKey(), Remove: true}}}); err != nil {
		t.Fatal(err)
	}
	go func() { // traffic sent without a valid session triggers the drop
		c, err := net.Dial("udp", "10.200.0.1:9")
		if err != nil {
			return
		}
		defer c.Close()
		for i := 0; i < 150; i++ {
			c.Write([]byte("x"))
			time.Sleep(100 * time.Millisecond)
		}
	}()
	waitFor(t, "table locked", 15*time.Second, func() bool {
		out := nftList(t)
		return out != "" && !strings.Contains(out, `oifname "vpntui0" accept`)
	})
	if out := nftList(t); !strings.Contains(out, "drop") || !strings.Contains(out, `oifname "lo" accept`) {
		t.Fatalf("not locked:\n%s", out)
	}
	if s := m.Status().State; s != state.Reconnecting && s != state.Locked {
		t.Fatalf("state %s", s)
	}
	// the dead interface does not linger
	waitFor(t, "interface removed", 5*time.Second, func() bool { return !netinfo.Exists(Iface) })
}

func TestPanicOffNetns(t *testing.T) {
	needNetns(t)
	st, p, priv, _, _ := lab(t)
	m := netnsManager(t, st)
	if err := m.Up(context.Background(), p, state.Secrets{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nftList(t), `oifname "vpntui0" accept`) || !netinfo.Exists(Iface) {
		t.Fatal("not armed")
	}
	if err := m.PanicOff(); err != nil {
		t.Fatal(err)
	}
	if ok, err := nft.TableExists(); ok || err != nil {
		t.Fatalf("table still present: %v %v", ok, err)
	}
	if netinfo.Exists(Iface) {
		t.Fatal("interface still present after panic_off")
	}
}

func TestWireGuardAdoptNetns(t *testing.T) {
	needNetns(t)
	st, p, priv, _, _ := lab(t)
	d := WireGuard{Store: st}
	eps, err := d.Endpoints(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.Adopt(context.Background(), p, Iface, 0); err == nil {
		t.Fatal("adoption without interface")
	}
	tun, _, err := d.Up(context.Background(), p, state.Secrets{PrivateKey: priv}, eps)
	if err != nil {
		t.Fatal(err)
	}
	adopted, info, err := d.Adopt(context.Background(), p, Iface, 0)
	if err != nil {
		t.Fatal(err)
	}
	if info.Iface != Iface || info.LHOST.String() != "10.200.0.2" || len(info.Learned) != 1 || info.Learned[0].String() != "10.200.0.0/24" {
		t.Fatalf("%+v", info)
	}
	_ = tun
	if err := adopted.Down(); err != nil {
		t.Fatal(err)
	}
	if netinfo.Exists(Iface) {
		t.Fatal("interface still present")
	}
}
