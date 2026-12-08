package rpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/driver"
	"github.com/Chiloute/vpn-tui/daemon/internal/events"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
	"github.com/Chiloute/vpn-tui/daemon/internal/state"
	"github.com/Chiloute/vpn-tui/proto"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type fakeTun struct{ dead chan struct{} }

func (f fakeTun) Down() error             { close(f.dead); return nil }
func (f fakeTun) Dead() <-chan struct{}   { return f.dead }
func (f fakeTun) Stats() (uint64, uint64) { return 7, 9 }
func (f fakeTun) Diag() state.TunnelDiag {
	age := 12 * time.Second
	return state.TunnelDiag{DNS: state.DNSInfo{Backend: "resolvectl", Servers: []string{"10.9.0.1"}, Domains: []string{"corp.test"}}, HandshakeAge: &age}
}

type fakeDriver struct {
	fail atomic.Bool
	otp  atomic.Value // last Secrets.OTP seen by Up
}

func (*fakeDriver) Endpoints(context.Context, *profile.Profile) ([]state.Endpoint, error) {
	return []state.Endpoint{{IP: netip.MustParseAddr("192.0.2.1"), Port: 51820, Proto: "udp"}}, nil
}

func (f *fakeDriver) Up(_ context.Context, _ *profile.Profile, s state.Secrets, _ []state.Endpoint) (state.Tunnel, state.Info, error) {
	f.otp.Store(s.OTP)
	if f.fail.Load() {
		return nil, state.Info{}, errors.New("handshake impossible")
	}
	return fakeTun{make(chan struct{})}, state.Info{Iface: "vpntui0", LHOST: netip.MustParseAddr("10.9.0.2"), LHOST6: netip.MustParseAddr("fd00::2"),
		Learned: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}}, nil
}

type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestVPNMethods(t *testing.T) {
	logs := &lockedBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	root, run := t.TempDir(), t.TempDir()
	st := &profile.Store{Root: root}
	st.Init()
	if _, err := st.Import("wireguard", "wg", "wg1", rd(t, "../wg/testdata/client.conf")); err != nil {
		t.Fatal(err)
	}
	fd := &fakeDriver{}
	mgr := &state.Manager{Drivers: map[string]state.Driver{"wireguard": fd}, FW: state.NoopFirewall{},
		Bus: events.NewBus(filepath.Join(run, "events.jsonl")), StatePath: filepath.Join(run, "state.json")}
	s, _ := New()
	s.Member, s.IdleTimeout, s.ReadTimeout, s.Store, s.Mgr = allow, time.Minute, 5*time.Second, st, mgr
	s.Busy = mgr.Active
	s.Routes = func(string) ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}, nil }
	path := serve(t, s)

	// subscriber
	sub, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	sub.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"events_subscribe"}` + "\n"))
	r := bufio.NewReader(sub)
	next := func() map[string]any {
		t.Helper()
		sub.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := r.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		json.Unmarshal(line, &m)
		return m
	}
	if m := next(); m["result"] == nil {
		t.Fatalf("ack: %v", m)
	}

	status := func() map[string]any {
		m := req(t, path, "status", map[string]any{})
		validate(t, m, "result_status")
		return m["result"].(map[string]any)
	}
	if r := status(); r["state"] != "disarmed" || r["profile"] != nil || r["lhost"] != nil || !reflect.DeepEqual(r["evidence"], map[string]any{"recording": false, "dir": nil, "last_error": nil}) {
		t.Fatalf("%v", r)
	}
	diag := func() map[string]any {
		m := req(t, path, "diagnostics", map[string]any{})
		validate(t, m, "result_diagnostics")
		return m["result"].(map[string]any)
	}
	if d := diag(); d["state"] != "disarmed" || d["rules"] != nil || d["interface"] != nil || d["handshake_age_s"] != nil {
		t.Fatalf("disarmed diagnostics: %v", d)
	}

	// errors
	if m := req(t, path, "up", map[string]any{"id": "wg1"}); code(m) != CodeInvalidPar {
		t.Errorf("without secrets: %v", m)
	}
	if m := req(t, path, "up", map[string]any{"id": "nope", "secrets": map[string]any{"private_key": key("X")}}); code(m) != CodeNotFound {
		t.Errorf("unknown: %v", m)
	}
	if m := req(t, path, "up", map[string]any{"id": 1}); code(m) != CodeInvalidPar {
		t.Errorf("invalid params: %v", m)
	}
	if m, _ := call(t, path, `{"jsonrpc":"2.0","id":1,"method":"up"}`); code(m) != CodeInvalidPar {
		t.Errorf("missing params: %v", m)
	}
	if m := req(t, path, "scope_learn_accept", map[string]any{"id": "wg1", "cidrs": []string{"10.1.0.1/24"}}); code(m) != CodeInvalidPar {
		t.Errorf("non-canonical cidr: %v", m)
	}

	// up / events / status armed
	pw := key("MARKERSECRET")
	if m := req(t, path, "up", map[string]any{"id": "wg1", "secrets": map[string]any{"private_key": pw}}); code(m) != 0 {
		t.Fatalf("up: %v", m)
	}
	for _, kind := range []string{"up", "scope_learned"} {
		m := next()
		if err := evSchema(t).Validate(m); err != nil {
			t.Fatal(err)
		}
		if m["method"] != "event" || m["params"].(map[string]any)["kind"] != kind {
			t.Fatalf("want %s, got %v", kind, m)
		}
	}
	if r := status(); r["state"] != "armed" || r["lhost"] != "10.9.0.2" || r["interface"] != "vpntui0" || r["profile"] != "wg1" || r["rx_bytes"] != 7.0 {
		t.Fatalf("%v", r)
	}
	if m := req(t, path, "up", map[string]any{"id": "wg1", "secrets": map[string]any{"private_key": pw}}); code(m) != CodeBusy {
		t.Errorf("already active: %v", m)
	}
	if r := status(); r["lhost6"] != "fd00::2" || len(r["route_leaks"].([]any)) != 0 {
		t.Fatalf("lhost6/route_leaks: %v", r)
	}
	if e, _ := status()["engagement"].(map[string]any); e == nil || e["not_before"] != "" || e["not_after"] != "" {
		t.Fatalf("engagement: %v", status())
	}
	d := diag()
	dnsd := d["dns"].(map[string]any)
	rules, _ := d["rules"].(string)
	if d["state"] != "armed" || d["interface"] != "vpntui0" || !strings.Contains(rules, "vpntui0") || d["handshake_age_s"] != 12.0 ||
		dnsd["backend"] != "resolvectl" || dnsd["servers"].([]any)[0] != "10.9.0.1" || dnsd["domains"].([]any)[0] != "corp.test" ||
		d["routes"].([]any)[0] != "10.9.0.0/24" {
		t.Fatalf("armed diagnostics: %v", d)
	}

	// scope_learn_accept
	m := req(t, path, "scope_learn_accept", map[string]any{"id": "wg1", "cidrs": []string{"10.1.0.0/24"}})
	validate(t, m, "profile")
	if sc := m["result"].(map[string]any)["scope"].(map[string]any); len(sc["cidrs"].([]any)) != 1 || len(sc["learned"].([]any)) != 1 {
		t.Fatalf("%v", sc)
	}
	if r := status(); len(r["scope"].([]any)) != 1 {
		t.Fatalf("scope: %v", r)
	}

	// down
	if m := req(t, path, "down", map[string]any{}); code(m) != 0 {
		t.Fatalf("down: %v", m)
	}
	if e := next(); e["params"].(map[string]any)["kind"] != "down" {
		t.Fatalf("%v", e)
	}
	if r := status(); r["state"] != "disarmed" {
		t.Fatalf("%v", r)
	}

	// OTP reaches the driver and is never logged
	if _, err := st.Import("openvpn", "thm", "thm", rd(t, "../ovpn/testdata/thm.ovpn")); err != nil {
		t.Fatal(err)
	}
	mgr.Drivers["openvpn"] = fd
	if m := req(t, path, "up", map[string]any{"id": "thm", "secrets": map[string]any{"username": "u", "password": "p", "otp": "OTPMARK123"}}); code(m) != 0 {
		t.Fatalf("up otp: %v", m)
	}
	if fd.otp.Load() != "OTPMARK123" {
		t.Fatalf("otp not forwarded: %v", fd.otp.Load())
	}
	if m := req(t, path, "up", map[string]any{"id": "thm", "secrets": map[string]any{"username": "u", "password": "p", "otp": "bad otp!"}}); code(m) != CodeInvalidPar {
		t.Errorf("bad otp: %v", m)
	}
	if m := req(t, path, "down", map[string]any{}); code(m) != 0 {
		t.Fatalf("down: %v", m)
	}

	// failed connection: clear error, locked (kill switch on), schema-conformant status
	fd.fail.Store(true)
	m = req(t, path, "up", map[string]any{"id": "wg1", "secrets": map[string]any{"private_key": pw}})
	if e, _ := m["error"].(map[string]any); e == nil || !strings.Contains(e["message"].(string), "connection failed") {
		t.Fatalf("%v", m)
	}
	if r := status(); r["state"] != "locked" {
		t.Fatalf("%v", r)
	}
	if d := diag(); d["state"] != "locked" || d["rules"] == nil {
		t.Fatalf("locked diagnostics: %v", d)
	}

	// no secret anywhere
	files := logs.String() + rd(t, filepath.Join(run, "state.json")) + rd(t, filepath.Join(run, "events.jsonl"))
	if strings.Contains(files, "MARKERSECRET") || strings.Contains(files, "OTPMARK123") {
		t.Fatal("secret leaked in logs / state.json / events.jsonl")
	}

	// subscriber ends cleanly when the client closes
	sub.Close()
}

// key builds a schema-valid WireGuard key containing marker.
func key(marker string) string {
	return strings.Repeat("A", 43-len(marker)) + marker + "="
}

func evSchema(t *testing.T) *jsonschema.Schema {
	doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader(proto.Schema))
	c := jsonschema.NewCompiler()
	c.AddResource(schemaBase, doc)
	sch, err := c.Compile(schemaBase + "#/$defs/event_notification")
	if err != nil {
		t.Fatal(err)
	}
	return sch
}

func TestUpInlineSecrets(t *testing.T) {
	doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader(proto.Schema))
	c := jsonschema.NewCompiler()
	c.AddResource(schemaBase, doc)
	sch, err := c.Compile(schemaBase + "#/$defs/params_up")
	if err != nil {
		t.Fatal(err)
	}
	pem := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	for name, v := range map[string]struct {
		secrets map[string]any
		ok      bool
	}{
		"inline only":    {map[string]any{"inline": map[string]any{"key": pem}}, true},
		"creds + inline": {map[string]any{"username": "u", "password": "p", "inline": map[string]any{"tls_crypt": pem}}, true},
		"empty":          {map[string]any{}, false},
		"empty inline":   {map[string]any{"inline": map[string]any{}}, false},
		"unknown key":    {map[string]any{"inline": map[string]any{"ca": pem}}, false},
		"too large":      {map[string]any{"inline": map[string]any{"key": strings.Repeat("A", 16385)}}, false},
		"user alone":     {map[string]any{"username": "u"}, false},
	} {
		err := sch.Validate(map[string]any{"id": "p", "secrets": v.secrets})
		if (err == nil) != v.ok {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

func TestUpInlineInvalidValue(t *testing.T) {
	root, run := t.TempDir(), t.TempDir()
	st := &profile.Store{Root: root}
	st.Init()
	if _, err := st.Import("wireguard", "wg", "wg1", rd(t, "../wg/testdata/client.conf")); err != nil {
		t.Fatal(err)
	}
	mgr := &state.Manager{Drivers: map[string]state.Driver{"wireguard": &fakeDriver{}}, FW: state.NoopFirewall{},
		Bus: events.NewBus(filepath.Join(run, "events.jsonl")), StatePath: filepath.Join(run, "state.json")}
	s, _ := New()
	s.Member, s.IdleTimeout, s.ReadTimeout, s.Store, s.Mgr = allow, time.Minute, 5*time.Second, st, mgr
	path := serve(t, s)
	m := req(t, path, "up", map[string]any{"id": "wg1", "secrets": map[string]any{"inline": map[string]any{"key": "SECRETJUNK"}}})
	if code(m) != CodeInvalidPar || strings.Contains(string(mustJSON(m)), "SECRETJUNK") {
		t.Errorf("%v", m)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestUpInlineInjectionNoLeak(t *testing.T) {
	root, run := t.TempDir(), t.TempDir()
	st := &profile.Store{Root: root}
	st.Init()
	if _, err := st.Import("wireguard", "wg", "wg1", rd(t, "../wg/testdata/client.conf")); err != nil {
		t.Fatal(err)
	}
	mgr := &state.Manager{Drivers: map[string]state.Driver{"wireguard": &fakeDriver{}}, FW: state.NoopFirewall{},
		Bus: events.NewBus(filepath.Join(run, "events.jsonl")), StatePath: filepath.Join(run, "state.json")}
	s, _ := New()
	s.Member, s.IdleTimeout, s.ReadTimeout, s.Store, s.Mgr = allow, time.Minute, 5*time.Second, st, mgr
	path := serve(t, s)
	v := "-----BEGIN PRIVATE KEY-----\n</key>: x\nplugin \"/tmp/e.so\"\n-----END PRIVATE KEY-----\n"
	m := req(t, path, "up", map[string]any{"id": "wg1", "secrets": map[string]any{"inline": map[string]any{"key": v}}})
	if code(m) != CodeInvalidPar || strings.Contains(string(mustJSON(m)), "e.so") {
		t.Errorf("%v", m)
	}
}

// ovpnLiteral is the real OpenVPN driver with a literal endpoint (no DNS in tests).
type ovpnLiteral struct{ driver.OpenVPN }

func (ovpnLiteral) Endpoints(context.Context, *profile.Profile) ([]state.Endpoint, error) {
	return []state.Endpoint{{IP: netip.MustParseAddr("192.0.2.1"), Port: 1194, Proto: "udp"}}, nil
}

func TestUpStaticChallengeNeedsOTP(t *testing.T) {
	root, run := t.TempDir(), t.TempDir()
	st := &profile.Store{Root: root}
	st.Init()
	conf := "client\nremote 192.0.2.1 1194\nauth-user-pass\nstatic-challenge \"Enter OTP\" 1\n"
	if _, err := st.Import("openvpn", "sc", "sc1", conf); err != nil {
		t.Fatal(err)
	}
	mgr := &state.Manager{Drivers: map[string]state.Driver{"openvpn": ovpnLiteral{driver.OpenVPN{Store: st, RunDir: run, Bin: "/nonexistent"}}}, FW: state.NoopFirewall{},
		Bus: events.NewBus(filepath.Join(run, "events.jsonl")), StatePath: filepath.Join(run, "state.json")}
	s, _ := New()
	s.Member, s.IdleTimeout, s.ReadTimeout, s.Store, s.Mgr = allow, time.Minute, 5*time.Second, st, mgr
	path := serve(t, s)
	m := req(t, path, "up", map[string]any{"id": "sc1", "secrets": map[string]any{"username": "u", "password": "p"}})
	if e, _ := m["error"].(map[string]any); code(m) != CodeInvalidPar || e == nil || !strings.Contains(e["message"].(string), "OTP required") {
		t.Errorf("%v", m)
	}
}

type fakeExec struct{}

func (fakeExec) Setup(string, []string) error   { return nil }
func (fakeExec) Teardown() error                { return nil }
func (fakeExec) DisableForwarding(string) error { return nil }
func (fakeExec) Available() bool                { return true }

func TestExecPrepare(t *testing.T) {
	root, run := t.TempDir(), t.TempDir()
	st := &profile.Store{Root: root}
	st.Init()
	if _, err := st.Import("wireguard", "wg", "wg1", rd(t, "../wg/testdata/client.conf")); err != nil {
		t.Fatal(err)
	}
	mgr := &state.Manager{Drivers: map[string]state.Driver{"wireguard": &fakeDriver{}}, FW: state.NoopFirewall{},
		Bus: events.NewBus(filepath.Join(run, "events.jsonl")), StatePath: filepath.Join(run, "state.json")}
	s, _ := New()
	s.Member, s.IdleTimeout, s.ReadTimeout, s.Store, s.Mgr = allow, time.Minute, 5*time.Second, st, mgr
	path := serve(t, s)

	if m := req(t, path, "exec_prepare", map[string]any{}); code(m) != CodeNotImplemen {
		t.Errorf("no exec host: %v", m)
	}
	mgr.Exec = fakeExec{}
	if m := req(t, path, "exec_prepare", map[string]any{}); code(m) != -32603 || !strings.Contains(m["error"].(map[string]any)["message"].(string), "armed") {
		t.Errorf("disarmed: %v", m)
	}
	if m := req(t, path, "up", map[string]any{"id": "wg1", "secrets": map[string]any{"private_key": key("X")}}); code(m) != 0 {
		t.Fatalf("up: %v", m)
	}
	m := req(t, path, "exec_prepare", map[string]any{})
	validate(t, m, "result_exec_prepare")
	if r := m["result"].(map[string]any); r["netns"] != "vpntui-exec" {
		t.Errorf("%v", m)
	}
	if m := req(t, path, "exec_prepare", map[string]any{"x": 1}); code(m) != CodeInvalidPar {
		t.Errorf("params: %v", m)
	}
}
