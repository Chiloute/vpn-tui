// Integration (rootless netns): unshare -Urn go test ./daemon/internal/driver/
// Without CAP_NET_ADMIN the test is skipped.
package driver

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/netinfo"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
	"github.com/Chiloute/vpn-tui/daemon/internal/state"
	"github.com/Chiloute/vpn-tui/daemon/internal/wg"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestWireGuardUpDown(t *testing.T) {
	probe := netlink.NewLinkAttrs()
	probe.Name = "wgprobe0"
	if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: probe}); err != nil {
		t.Skipf("no CAP_NET_ADMIN/wireguard: %v", err)
	}
	pl, _ := netlink.LinkByName("wgprobe0")
	netlink.LinkDel(pl)

	priv, _ := wgtypes.GeneratePrivateKey()
	peer, _ := wgtypes.GeneratePrivateKey()
	conf := fmt.Sprintf("[Interface]\nPrivateKey = @keyring\nAddress = 10.200.0.2/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 10.200.0.0/24, 10.201.0.0/16\n",
		peer.PublicKey())
	st := &profile.Store{Root: t.TempDir()}
	st.Init()
	p, err := st.Import("wireguard", "wg", "wg1", conf)
	if err != nil {
		t.Fatal(err)
	}
	m := &state.Manager{Drivers: map[string]state.Driver{"wireguard": WireGuard{Store: st, HandshakeWait: 300 * time.Millisecond}}, FW: state.NoopFirewall{},
		StatePath: filepath.Join(t.TempDir(), "state.json")}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if err := m.Up(ctx, p, state.Secrets{}); err == nil {
		t.Fatal("up without private key accepted")
	}
	if netinfo.Exists(Iface) {
		t.Fatal("interface created despite the failure")
	}
	// unreachable peer (192.0.2.1): no handshake -> failure, everything undone (success is covered in netns)
	err = m.Up(ctx, p, state.Secrets{PrivateKey: priv.String()})
	if !errors.Is(err, wg.ErrNoHandshake) {
		t.Fatalf("up without peer: %v", err)
	}
	if netinfo.Exists(Iface) || m.Status().State != state.Locked { // kill switch: failed up -> locked
		t.Fatalf("leftovers after handshake failure: %v %+v", netinfo.Exists(Iface), m.Status())
	}
}

func TestNeedsResolve(t *testing.T) {
	st := &profile.Store{Root: t.TempDir()}
	st.Init()
	wgc := func(ep string) string {
		return "[Interface]\nPrivateKey = @keyring\nAddress = 10.200.0.2/32\n\n[Peer]\nPublicKey = " + strings.Repeat("A", 43) + "=\nEndpoint = " + ep + "\nAllowedIPs = 10.200.0.0/24\n"
	}
	ovc := func(host string) string {
		return "client\ndev tun\nproto udp\nremote " + host + " 1194\nnobind\n"
	}
	for _, c := range []struct {
		typ, id, conf string
		want          bool
	}{
		{"wireguard", "wg-ip", wgc("192.0.2.1:51820"), false},
		{"wireguard", "wg-ip6", wgc("[2001:db8::1]:51820"), false},
		{"wireguard", "wg-name", wgc("vpn.example.com:51820"), true},
		{"openvpn", "ov-ip", ovc("192.0.2.1"), false},
		{"openvpn", "ov-name", ovc("vpn.example.com"), true},
	} {
		p, err := st.Import(c.typ, c.id, c.id, c.conf)
		if err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		var got bool
		if c.typ == "wireguard" {
			got = WireGuard{Store: st}.NeedsResolve(p)
		} else {
			got = OpenVPN{Store: st}.NeedsResolve(p)
		}
		if got != c.want {
			t.Errorf("%s: NeedsResolve=%v", c.id, got)
		}
	}
	if !(WireGuard{Store: st}).NeedsResolve(&profile.Profile{ID: "missing"}) {
		t.Error("unreadable config must resolve")
	}
}

type fakeBackend struct{ err error }

func (fakeBackend) Name() string { return "fake" }
func (b fakeBackend) Apply(context.Context, string, []netip.Addr, []string, bool) error {
	return b.err
}
func (fakeBackend) Revert(context.Context, string) error { return nil }

func TestDNSRecorder(t *testing.T) {
	if b, r := recordDNS(nil); b != nil || r != nil {
		t.Fatal("nil backend must stay nil")
	}
	for _, c := range []struct {
		err  error
		want string
	}{{nil, "fake"}, {errors.New("boom"), ""}} {
		b, r := recordDNS(fakeBackend{c.err})
		b.Apply(context.Background(), Iface, []netip.Addr{netip.MustParseAddr("10.0.0.1")}, []string{"corp.test"}, false)
		d := (&diagTunnel{rec: r}).Diag()
		if d.DNS.Backend != c.want || c.want != "" && (d.DNS.Servers[0] != "10.0.0.1" || d.DNS.Domains[0] != "corp.test") || d.HandshakeAge != nil {
			t.Errorf("%v: %+v", c.err, d)
		}
	}
	h := time.Now().Add(-5 * time.Second)
	if d := (&diagTunnel{hs: func() time.Time { return h }}).Diag(); d.HandshakeAge == nil || *d.HandshakeAge < 5*time.Second {
		t.Errorf("%+v", d)
	}
}

func TestOpenVPNUpMissingInline(t *testing.T) {
	root := t.TempDir()
	st := &profile.Store{Root: root}
	st.Init()
	conf := "client\nremote 192.0.2.1 1194\n<key>\n@keyring\n</key>\n"
	if _, err := st.Import("openvpn", "o", "o1", conf); err != nil {
		t.Fatal(err)
	}
	p, _ := st.Get("o1")
	_, _, err := OpenVPN{Store: st, RunDir: t.TempDir(), Bin: "/nonexistent"}.Up(context.Background(), p, state.Secrets{}, nil)
	if !errors.Is(err, ErrSecrets) || err.Error() != "missing inline secret: key" {
		t.Fatalf("%v", err)
	}
	_, _, err = OpenVPN{Store: st, RunDir: t.TempDir(), Bin: "/nonexistent"}.Up(context.Background(), p, state.Secrets{Inline: state.InlineSecrets{Key: "-----BEGIN PRIVATE KEY-----\n</key>: junk\n-----END PRIVATE KEY-----\n"}}, nil)
	if !errors.Is(err, ErrSecrets) || strings.Contains(err.Error(), "junk") {
		t.Fatalf("%v", err)
	}
}

func TestOpenVPNUpMissingOTP(t *testing.T) {
	st := &profile.Store{Root: t.TempDir()}
	st.Init()
	conf := "client\nremote 192.0.2.1 1194\nauth-user-pass\nstatic-challenge \"Enter OTP\" 1\n"
	if _, err := st.Import("openvpn", "o", "o2", conf); err != nil {
		t.Fatal(err)
	}
	p, _ := st.Get("o2")
	run := t.TempDir()
	_, _, err := OpenVPN{Store: st, RunDir: run, Bin: "/nonexistent"}.Up(context.Background(), p, state.Secrets{Username: "alice", Password: "pw"}, nil)
	if !errors.Is(err, ErrSecrets) || !strings.Contains(err.Error(), "OTP required") {
		t.Fatalf("%v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(run, "*")); len(left) != 0 {
		t.Errorf("openvpn must not start, leftovers: %v", left)
	}
}
