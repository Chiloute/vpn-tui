package evidence

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManifest(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadManifest(dir); err == nil {
		t.Fatal("missing manifest should error")
	}
	st := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	e := Entry{
		Event:  "sealed",
		Sealed: Sealed{File: "scope-1.pcap.age", Kind: "scope", SHA256Plain: "aa", SHA256Sealed: "bb", Bytes: 12, ClosedAt: st},
		Meta:   Meta{Iface: "vpntui0", Filter: "net 10.0.0.0/8", Snaplen: 256, TcpdumpVersion: "4.99", Profile: "p", LHost: "10.8.0.2", Start: st, End: st.Add(time.Minute)},
	}
	for range 2 {
		if err := AppendManifest(dir, e); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ReadManifest(dir)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if got[1] != e {
		t.Fatalf("got %+v want %+v", got[1], e)
	}
	os.WriteFile(filepath.Join(dir, ManifestName), []byte("{bad\n"), 0o640)
	if _, err := ReadManifest(dir); err == nil {
		t.Fatal("corrupt line accepted")
	}
}
