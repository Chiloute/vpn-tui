package profile

import (
	"bytes"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/Chiloute/vpn-tui/daemon/internal/ovpn"
)

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newStore(t *testing.T) *Store {
	s := &Store{Root: t.TempDir()}
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStoreLifecycle(t *testing.T) {
	s := newStore(t)
	thm := read(t, "../ovpn/testdata/thm.ovpn")
	wgc := read(t, "../wg/testdata/client.conf")

	p, err := s.Import("openvpn", "THM Room 1", "", thm)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "thm-room-1" || p.Config != "client.ovpn" || p.Color != "base0D" {
		t.Fatalf("%+v", p)
	}
	w, err := s.Import("wireguard", "wg", "wg1", wgc)
	if err != nil || w.Secrets.KeyringRef != "vpn-tui/wg1" {
		t.Fatalf("%v %+v", err, w)
	}
	if _, err := s.Import("wireguard", "wg", "wg1", wgc); !errors.Is(err, ErrExists) {
		t.Fatalf("want ErrExists, got %v", err)
	}

	// permissions
	for path, want := range map[string]fs.FileMode{
		"profiles":                         0o700,
		"profiles/wg1":                     0o700,
		"profiles/wg1/profile.toml":        0o600,
		"profiles/wg1/wg.conf":             0o600,
		"profiles/thm-room-1/client.ovpn":  0o600,
		"profiles/thm-room-1/profile.toml": 0o600,
	} {
		fi, err := os.Stat(filepath.Join(s.Root, path))
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v", path, fi, err)
		}
	}

	l, err := s.List()
	if err != nil || len(l) != 2 || l[0].ID != "thm-room-1" {
		t.Fatalf("%v %v", l, err)
	}

	name, cidrs := "renamed", []string{"10.10.0.0/16"}
	u, err := s.Update("wg1", Update{Name: &name, Scope: &Scope{CIDRs: cidrs, Exclude: []string{}, Learned: []string{}}})
	if err != nil || u.Name != "renamed" || u.Type != "wireguard" || u.Secrets.KeyringRef != "vpn-tui/wg1" {
		t.Fatalf("%v %+v", err, u)
	}
	g, _ := s.Get("wg1")
	if g.Scope.CIDRs[0] != "10.10.0.0/16" {
		t.Fatal("not persisted")
	}
	bad := []string{"10.10.0.1/16"}
	if _, err := s.Update("wg1", Update{Scope: &Scope{CIDRs: bad}}); err == nil {
		t.Fatal("non canonical CIDR accepted")
	}
	for _, col := range []string{"red", "#ff0000", "base10"} {
		if _, err := s.Update("wg1", Update{Color: &col}); err == nil {
			t.Fatalf("bad color %q accepted", col)
		}
	}
	col := "base0D"
	if u, err := s.Update("wg1", Update{Color: &col}); err != nil || u.Color != "base0D" {
		t.Fatalf("base0D refused: %v", err)
	}

	if err := s.Delete("wg1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("wg1"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.Delete("wg1"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestBadIDsAndSymlink(t *testing.T) {
	s := newStore(t)
	thm := read(t, "../ovpn/testdata/thm.ovpn")
	for _, id := range []string{"../x", "A", "a/b", "-a", ""} {
		if id == "" {
			continue // empty means "derive from name"
		}
		if _, err := s.Import("openvpn", "x", id, thm); err == nil {
			t.Errorf("import id %q accepted", id)
		}
		if _, err := s.Get(id); err == nil {
			t.Errorf("get id %q accepted", id)
		}
		if err := s.Delete(id); err == nil {
			t.Errorf("delete id %q accepted", id)
		}
	}
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "profile.toml"), []byte("x"), 0o600)
	if err := os.Symlink(outside, filepath.Join(s.Root, "profiles", "evil")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("evil"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("symlink get: %v", err)
	}
	if _, err := s.Update("evil", Update{}); err == nil {
		t.Error("symlink update accepted")
	}
	if err := s.Delete("evil"); err == nil {
		t.Error("symlink delete accepted")
	}
	if _, err := s.Import("openvpn", "x", "evil", thm); !errors.Is(err, ErrExists) {
		t.Errorf("import over symlink: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "client.ovpn")); err == nil {
		t.Error("wrote through symlink")
	}
	if l, _ := s.List(); len(l) != 0 {
		t.Errorf("symlink listed: %v", l)
	}
}

func TestListSkipsAndLogsBroken(t *testing.T) {
	s := newStore(t)
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	if err := os.Mkdir(filepath.Join(s.Root, "profiles", "broken"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(s.Root, "profiles", "broken", "profile.toml"), []byte("not toml ="), 0o600)
	l, err := s.List()
	if err != nil || len(l) != 0 {
		t.Fatalf("%v %v", l, err)
	}
	if !strings.Contains(buf.String(), "broken") {
		t.Fatalf("no warning with id: %q", buf.String())
	}
}

func TestRejectedImportLeavesNothing(t *testing.T) {
	s := newStore(t)
	for _, f := range []string{"thm-with-secrets.ovpn", "evil-up.ovpn"} {
		_, err := s.Import("openvpn", "x", "", read(t, "../ovpn/testdata/"+f))
		var re *ovpn.RejectError
		if !errors.As(err, &re) {
			t.Fatalf("%s: %v", f, err)
		}
	}
	filepath.WalkDir(s.Root, func(p string, d fs.DirEntry, err error) error {
		if !d.IsDir() {
			t.Errorf("unexpected file %s", p)
		}
		return nil
	})
	if strings.Contains(Slug("  Été  --Box!! "), "--") || Slug("!!!") != "" {
		t.Error("slug")
	}
}

func TestReadConfig(t *testing.T) {
	s := newStore(t)
	if _, err := s.Import("wireguard", "wg", "wg1", read(t, "../wg/testdata/client.conf")); err != nil {
		t.Fatal(err)
	}
	b, err := s.ReadConfig("wg1")
	if err != nil || !strings.Contains(string(b), "[Peer]") {
		t.Fatalf("%v %q", err, b)
	}
	if _, err := s.ReadConfig("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	cfg := filepath.Join(s.Root, "profiles", "wg1", "wg.conf")
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("x"), 0o600)
	os.Remove(cfg)
	if err := os.Symlink(secret, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadConfig("wg1"); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestExtendedModel(t *testing.T) {
	s := newStore(t)
	w, err := s.Import("wireguard", "wg", "wg1", read(t, "../wg/testdata/client.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if len(w.DNS.Servers) == 0 {
		t.Fatal("wg DNS not imported into dns.servers")
	}
	// legacy toml without the new fields loads with defaults
	legacy := "id='old'\nname='o'\ntype='openvpn'\nconfig='client.ovpn'\ncolor='base0D'\n[killswitch]\nenabled=true\n"
	if err := os.MkdirAll(filepath.Join(s.Root, "profiles/old"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Root, "profiles/old/profile.toml"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	o, err := s.Get("old")
	if err != nil || o.Killswitch.RequireScope || o.Killswitch.NAT || o.Engagement != (Engagement{}) || len(o.Hosts) != 0 || len(o.Scope.Forbidden) != 0 {
		t.Fatalf("%v %+v", err, o)
	}
	bad := []Update{
		{DNS: &DNS{Servers: []string{}, Force: true}},
		{DNS: &DNS{Servers: []string{}, Domains: []string{"-x.com"}}},
		{Engagement: &Engagement{NotBefore: "2026-02-01T00:00:00Z", NotAfter: "2026-01-01T00:00:00Z"}},
		{Engagement: &Engagement{NotBefore: "yesterday"}},
		{Hosts: &map[string]string{"a b": "1.1.1.1"}},
		{Hosts: &map[string]string{"a.lab": "fe80::1%eth0"}},
		{Scope: &Scope{Forbidden: []string{"10.0.0.1/8"}}},
	}
	for i, u := range bad {
		if _, err := s.Update("wg1", u); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	ok := Update{
		Engagement: &Engagement{NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2026-02-01T00:00:00+01:00", RecordEgress: true},
		Hosts:      &map[string]string{"dc.lab.local": "10.0.0.5"},
		Scope:      &Scope{Forbidden: []string{"10.0.0.0/24"}},
	}
	if _, err := s.Update("wg1", ok); err != nil {
		t.Fatal(err)
	}
}

func TestImportInlineOnlyKeyringRef(t *testing.T) {
	s := newStore(t)
	p, err := s.Import("openvpn", "o", "o1", "client\nremote 192.0.2.1 1194\n<key>\n@keyring\n</key>\n")
	if err != nil || p.Secrets.KeyringRef != "vpn-tui/o1" {
		t.Fatalf("%v %v", p, err)
	}
	if q, err := s.Import("openvpn", "p", "o2", "client\nremote 192.0.2.1 1194\n"); err != nil || q.Secrets.KeyringRef != "" {
		t.Fatalf("%v %v", q, err)
	}
}

func TestEvidenceDefaultsBoundsAndValidation(t *testing.T) {
	s := newStore(t)
	p, err := s.Import("wireguard", "w", "w", read(t, "../wg/testdata/client.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Evidence.Enabled || p.Evidence.RotateMinutes != 15 || p.Evidence.RotateMB != 100 || p.Evidence.MaxMB != 10240 ||
		p.Evidence.RetentionDaysPcap != 30 || p.Evidence.RetentionDaysFlows != 365 {
		t.Fatalf("defaults: %+v", p.Evidence)
	}
	// old profile.toml without [evidence] gets the defaults
	path := filepath.Join(s.Root, "profiles", "w", "profile.toml")
	b := read(t, path)
	b, _, _ = strings.Cut(b, "[evidence]")
	if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	if g, err := s.Get("w"); err != nil || g.Evidence.RotateMB != 100 || g.Evidence.RetentionDaysFlows != 365 {
		t.Fatalf("old profile: %v %+v", err, g)
	}

	id, _ := age.GenerateX25519Identity()
	good := id.Recipient().String()
	ev := func(f func(e *Evidence)) *Evidence { e := DefaultEvidence(); f(&e); return &e }
	ks := &Killswitch{Enabled: true}
	sc := &Scope{CIDRs: []string{"10.0.0.0/8"}, Exclude: []string{}, Learned: []string{}, Forbidden: []string{}}
	for name, c := range map[string]Update{
		"no recipient":    {Evidence: ev(func(e *Evidence) { e.Enabled = true }), Killswitch: ks, Scope: sc},
		"bad recipient":   {Evidence: ev(func(e *Evidence) { e.Recipients = []string{"nope"} })},
		"17 recipients":   {Evidence: ev(func(e *Evidence) { e.Recipients = make([]string, 17) })},
		"no killswitch":   {Evidence: ev(func(e *Evidence) { e.Enabled = true; e.Recipients = []string{good} }), Killswitch: &Killswitch{}, Scope: sc},
		"no scope":        {Evidence: ev(func(e *Evidence) { e.Enabled = true; e.Recipients = []string{good} }), Killswitch: ks},
		"rotate_minutes0": {Evidence: ev(func(e *Evidence) { e.RotateMinutes = 0 })},
		"rotate_mb big":   {Evidence: ev(func(e *Evidence) { e.RotateMB = 4097 })},
		"max_mb small":    {Evidence: ev(func(e *Evidence) { e.MaxMB = 99 })},
		"pcap days":       {Evidence: ev(func(e *Evidence) { e.RetentionDaysPcap = 3651 })},
		"flows days":      {Evidence: ev(func(e *Evidence) { e.RetentionDaysFlows = 0 })},
	} {
		var iv *InvalidError
		if _, err := s.Update("w", c); !errors.As(err, &iv) {
			t.Errorf("%s: want InvalidError, got %v", name, err)
		}
	}
	u := Update{Evidence: ev(func(e *Evidence) { e.Enabled = true; e.Recipients = []string{good} }), Killswitch: ks, Scope: sc}
	if g, err := s.Update("w", u); err != nil || !g.Evidence.Enabled {
		t.Fatalf("valid: %v", err)
	}
}
