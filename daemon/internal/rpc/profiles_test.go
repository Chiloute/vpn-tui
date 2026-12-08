package rpc

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
	"github.com/Chiloute/vpn-tui/proto"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func startStore(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	st := &profile.Store{Root: root}
	if err := st.Init(); err != nil {
		t.Fatal(err)
	}
	s, _ := New()
	s.Member, s.IdleTimeout, s.ReadTimeout, s.Store = allow, time.Minute, 5*time.Second, st
	return serve(t, s), root
}

func rd(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func req(t *testing.T, path, method string, params any) map[string]any {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	m, _ := call(t, path, string(b))
	return m
}

func validate(t *testing.T, m map[string]any, def string) {
	t.Helper()
	doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader(proto.Schema))
	c := jsonschema.NewCompiler()
	c.AddResource(schemaBase, doc)
	for _, d := range []string{"response", def} {
		sch, err := c.Compile(schemaBase + "#/$defs/" + d)
		if err != nil {
			t.Fatal(err)
		}
		var v any = m
		if d != "response" {
			v = m["result"]
		}
		if err := sch.Validate(v); err != nil {
			t.Errorf("%s: %v (%v)", d, err, m)
		}
	}
}

func TestProfileRPC(t *testing.T) {
	path, _ := startStore(t)
	thm := rd(t, "../ovpn/testdata/thm.ovpn")
	wgc := rd(t, "../wg/testdata/client.conf")

	m := req(t, path, "profile_import", map[string]any{"type": "openvpn", "name": "THM", "content": thm})
	validate(t, m, "result_profile_import")
	if m["result"].(map[string]any)["id"] != "thm" {
		t.Fatal(m)
	}
	m = req(t, path, "profile_import", map[string]any{"type": "wireguard", "name": "w", "id": "w", "content": wgc})
	validate(t, m, "result_profile_import")
	if m["result"].(map[string]any)["has_secrets"] != true {
		t.Fatal(m)
	}
	if r, _ := m["result"].(map[string]any)["remote"].(string); r == "" {
		t.Fatalf("no remote: %v", m)
	}
	if m = req(t, path, "profile_import", map[string]any{"type": "wireguard", "name": "w", "id": "w", "content": wgc}); code(m) != CodeImportRejected {
		t.Fatalf("dup: %v", m)
	}
	m = req(t, path, "list", map[string]any{})
	validate(t, m, "result_list")
	for _, x := range m["result"].(map[string]any)["profiles"].([]any) {
		if x.(map[string]any)["id"] == "thm" && x.(map[string]any)["remote"] == nil {
			t.Fatal("thm remote missing")
		}
	}
	if len(m["result"].(map[string]any)["profiles"].([]any)) != 2 {
		t.Fatal(m)
	}
	m = req(t, path, "profile_update", map[string]any{"id": "w", "name": "new", "tags": []string{"a"}, "color": "base0D"})
	validate(t, m, "result_profile_update")
	if m["result"].(map[string]any)["color"] != "base0D" {
		t.Fatal(m)
	}
	for _, c := range []string{"#ff0000", "base10"} {
		if req(t, path, "profile_update", map[string]any{"id": "w", "color": c})["error"] == nil {
			t.Fatalf("color %q accepted", c)
		}
	}
	if code(req(t, path, "profile_update", map[string]any{"id": "w", "scope": map[string]any{"cidrs": []string{"10.0.0.1/8"}, "exclude": []string{}, "learned": []string{}}})) != CodeImportRejected {
		t.Fatal("non canonical accepted")
	}
	if code(req(t, path, "profile_update", map[string]any{"id": "nope"})) != CodeNotFound {
		t.Fatal("want not_found")
	}
	m = req(t, path, "profile_delete", map[string]any{"id": "w"})
	validate(t, m, "result_profile_delete")
	if code(req(t, path, "profile_delete", map[string]any{"id": "w"})) != CodeNotFound {
		t.Fatal("want not_found")
	}
}

func TestImportRejectedNoSecretOnDisk(t *testing.T) {
	path, root := startStore(t)
	for _, f := range []string{"evil-up.ovpn", "thm-with-secrets.ovpn"} {
		m := req(t, path, "profile_import", map[string]any{"type": "openvpn", "name": "x", "content": rd(t, "../ovpn/testdata/"+f)})
		if code(m) != CodeImportRejected {
			t.Fatalf("%s: %v", f, m)
		}
		validate(t, m, "response")
	}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if d.IsDir() {
			return nil
		}
		t.Errorf("unexpected file %s", p)
		return nil
	})
}

func TestNoSecretInLogs(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	path, _ := startStore(t)
	const marker = "MARKER-s3cr3t-zzz"
	for _, c := range []string{rd(t, "../ovpn/testdata/thm.ovpn") + "\n# " + marker + "\n", "client\nauth-user-pass " + marker + "\n"} {
		req(t, path, "profile_import", map[string]any{"type": "openvpn", "name": "m", "content": c})
	}
	if buf.Len() == 0 || strings.Contains(buf.String(), marker) {
		t.Fatalf("logs empty or leaking: %q", buf.String())
	}
}

func TestProfileUpdateKillswitch(t *testing.T) {
	path, root := startStore(t)
	req(t, path, "profile_import", map[string]any{"type": "wireguard", "name": "w", "id": "w", "content": rd(t, "../wg/testdata/client.conf")})
	ks := map[string]any{"enabled": true, "allow_internet": false, "block_ipv6": true}
	m := req(t, path, "profile_update", map[string]any{"id": "w", "killswitch": ks})
	validate(t, m, "result_profile_update")
	// partial update without killswitch leaves it unchanged
	req(t, path, "profile_update", map[string]any{"id": "w", "name": "x"})
	for _, m := range []map[string]any{req(t, path, "list", map[string]any{}), req(t, path, "profile_update", map[string]any{"id": "w"})} {
		var got any
		if r, ok := m["result"].(map[string]any); ok && r["profiles"] != nil {
			got = r["profiles"].([]any)[0].(map[string]any)["killswitch"]
		} else {
			got = m["result"].(map[string]any)["killswitch"]
		}
		if !reflect.DeepEqual(got, any(map[string]any{"enabled": true, "allow_internet": false, "block_ipv6": true, "require_scope": false, "nat": false})) {
			t.Fatalf("killswitch = %v", got)
		}
	}
	b, err := os.ReadFile(filepath.Join(root, "profiles", "w", "profile.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"enabled = true", "allow_internet = false", "block_ipv6 = true"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("toml without %q: %s", want, b)
		}
	}
	if req(t, path, "profile_update", map[string]any{"id": "w", "killswitch": map[string]any{"enabled": true, "allow_internet": true, "block_ipv6": true, "bogus": 1}})["error"] == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestProfileUpdateKeepsNewFields(t *testing.T) {
	path, _ := startStore(t)
	req(t, path, "profile_import", map[string]any{"type": "wireguard", "name": "w", "id": "w", "content": rd(t, "../wg/testdata/client.conf")})
	m := req(t, path, "profile_update", map[string]any{"id": "w",
		"scope":      map[string]any{"cidrs": []string{"10.0.0.0/8"}, "exclude": []string{}, "learned": []string{}, "forbidden": []string{"10.1.0.0/16"}},
		"killswitch": map[string]any{"enabled": true, "allow_internet": false, "block_ipv6": true, "require_scope": true, "nat": true},
		"dns":        map[string]any{"servers": []string{"1.1.1.1"}, "force": true, "domains": []string{"lab.local"}}})
	validate(t, m, "result_profile_update")
	if m["error"] != nil {
		t.Fatal(m)
	}
	// old-shape objects must not wipe the new fields
	m = req(t, path, "profile_update", map[string]any{"id": "w",
		"scope":      map[string]any{"cidrs": []string{"10.2.0.0/16"}, "exclude": []string{}, "learned": []string{}},
		"killswitch": map[string]any{"enabled": true, "allow_internet": true, "block_ipv6": true},
		"dns":        map[string]any{"servers": []string{"9.9.9.9"}, "force": true}})
	validate(t, m, "result_profile_update")
	r := m["result"].(map[string]any)
	if !reflect.DeepEqual(r["scope"].(map[string]any)["forbidden"], []any{"10.1.0.0/16"}) ||
		r["killswitch"].(map[string]any)["require_scope"] != true || r["killswitch"].(map[string]any)["nat"] != true ||
		!reflect.DeepEqual(r["dns"].(map[string]any)["domains"], []any{"lab.local"}) ||
		r["scope"].(map[string]any)["cidrs"].([]any)[0] != "10.2.0.0/16" {
		t.Fatalf("new fields wiped: %v", r)
	}
	// explicit values, including empty lists, replace
	m = req(t, path, "profile_update", map[string]any{"id": "w",
		"scope":      map[string]any{"cidrs": []string{}, "exclude": []string{}, "learned": []string{}, "forbidden": []string{}},
		"killswitch": map[string]any{"enabled": true, "allow_internet": true, "block_ipv6": true, "require_scope": false, "nat": false},
		"dns":        map[string]any{"servers": []string{"9.9.9.9"}, "force": true, "domains": []string{}}})
	r = m["result"].(map[string]any)
	if len(r["scope"].(map[string]any)["forbidden"].([]any)) != 0 || r["killswitch"].(map[string]any)["nat"] != false ||
		len(r["dns"].(map[string]any)["domains"].([]any)) != 0 {
		t.Fatalf("explicit values not applied: %v", r)
	}
}

func TestProfileUpdateEvidencePartialMerge(t *testing.T) {
	path, _ := startStore(t)
	req(t, path, "profile_import", map[string]any{"type": "wireguard", "name": "w", "id": "w", "content": rd(t, "../wg/testdata/client.conf")})
	m := req(t, path, "profile_update", map[string]any{"id": "w", "evidence": map[string]any{"rotate_mb": 50, "full_payload": true}})
	validate(t, m, "result_profile_update")
	m = req(t, path, "profile_update", map[string]any{"id": "w", "evidence": map[string]any{"max_mb": 500}})
	validate(t, m, "result_profile_update")
	e, _ := m["result"].(map[string]any)["evidence"].(map[string]any)
	if e["rotate_mb"] != float64(50) || e["full_payload"] != true || e["max_mb"] != float64(500) || e["rotate_minutes"] != float64(15) {
		t.Fatalf("merge: %v", e)
	}
	if m = req(t, path, "profile_update", map[string]any{"id": "w", "evidence": map[string]any{"bogus": 1}}); m["error"] == nil {
		t.Fatal("unknown field accepted")
	}
	if m = req(t, path, "profile_update", map[string]any{"id": "w", "evidence": map[string]any{"enabled": true}}); m["error"] == nil {
		t.Fatal("enabled without recipients accepted")
	}
}
