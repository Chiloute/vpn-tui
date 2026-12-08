package evidence

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func attr(typ uint16, val ...[]byte) []byte {
	var p []byte
	for _, v := range val {
		p = append(p, v...)
	}
	b := make([]byte, 4, 4+len(p)+3)
	binary.NativeEndian.PutUint16(b, uint16(4+len(p)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	b = append(b, p...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func be16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func be64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

func sampleMsg() []byte {
	tuple := attr(1|0x8000,
		attr(1|0x8000, attr(1, []byte{10, 0, 0, 1}), attr(2, []byte{192, 0, 2, 9})),
		attr(2|0x8000, attr(1, []byte{6}), attr(2, be16(40000)), attr(3, be16(443))))
	return append([]byte{2, 0, 0, 0}, append(append(tuple,
		attr(9|0x8000, attr(1, be64(3)), attr(2, be64(300)))...),
		attr(10|0x8000, attr(1, be64(2)), attr(2, be64(200)))...)...)
}

func TestParseCT(t *testing.T) {
	e, ok := parseCT(sampleMsg())
	want := ctEntry{proto: 6, src: netip.MustParseAddr("10.0.0.1"), dst: netip.MustParseAddr("192.0.2.9"), sport: 40000, dport: 443, po: 3, bo: 300, pr: 2, br: 200}
	if !ok || e != want {
		t.Fatalf("got %+v %v", e, ok)
	}
}

func TestParseCTRobust(t *testing.T) {
	good := sampleMsg()
	r := rand.New(rand.NewSource(1))
	for i := 0; i <= len(good); i++ {
		parseCT(good[:i])
	}
	for i := 0; i < 20000; i++ {
		b := make([]byte, r.Intn(120))
		r.Read(b)
		parseCT(b)
		m := append([]byte(nil), good...)
		m[r.Intn(len(m))] = byte(r.Intn(256))
		parseCT(m)
	}
}

func TestMatch(t *testing.T) {
	f := &FlowLog{o: FlowOpts{
		Scope:   []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		Exclude: []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")},
		LHOST4:  netip.MustParseAddr("10.8.0.2"),
	}}
	for _, c := range []struct {
		src, dst string
		want     bool
	}{
		{"1.1.1.1", "192.0.2.5", true},
		{"1.1.1.1", "192.0.2.200", false},
		{"1.1.1.1", "198.51.100.1", false},
		{"10.8.0.2", "198.51.100.1", true},
		{"::1", "2001:db8::1", false},
	} {
		if got := f.match(netip.MustParseAddr(c.src), netip.MustParseAddr(c.dst)); got != c.want {
			t.Errorf("%s->%s: %v", c.src, c.dst, got)
		}
	}
}

func TestDiffFlows(t *testing.T) {
	a := ctEntry{proto: 6, sport: 1, po: 5}
	b := ctEntry{proto: 17, sport: 2}
	c := ctEntry{proto: 6, sport: 3}
	s, e := diffFlows(map[ctKey]ctEntry{a.key(): a, b.key(): b}, map[ctKey]ctEntry{b.key(): b, c.key(): c})
	if len(s) != 1 || s[0] != c || len(e) != 1 || e[0] != a {
		t.Fatalf("started %v ended %v", s, e)
	}
}

func TestLineJSONAndAccountingNote(t *testing.T) {
	old := acctPath
	t.Cleanup(func() { acctPath = old })
	acctPath = filepath.Join(t.TempDir(), "acct")
	os.WriteFile(acctPath, []byte("0\n"), 0o600)
	var out []Line
	f := &FlowLog{o: FlowOpts{Scope: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Writer: func(l Line) { out = append(out, l) }}}
	e := ctEntry{proto: 17, src: netip.MustParseAddr("10.0.0.1"), dst: netip.MustParseAddr("192.0.2.1"), sport: 5, dport: 53}
	f.emit("end", &e, false)
	f.emit("end", &e, false)
	if len(out) != 3 || out[0].Event != "note" || out[1].Event != "end" {
		t.Fatalf("%+v", out)
	}
	b, _ := json.Marshal(out[0])
	if string(b) != `{"event":"note","msg":"conntrack accounting disabled: bytes are 0"}` {
		t.Fatal(string(b))
	}
	var m map[string]any
	b, _ = json.Marshal(out[1])
	json.Unmarshal(b, &m)
	for _, k := range []string{"t", "proto", "src", "sport", "dst", "dport", "packets_orig", "bytes_orig", "packets_reply", "bytes_reply"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %s in %s", k, b)
		}
	}
}

func TestCounterDeltas(t *testing.T) {
	p := map[string]BlockedDelta{"a": {"a", 5, 50}, "b": {"b", 1, 1}}
	c := map[string]BlockedDelta{"a": {"a", 7, 90}, "b": {"b", 1, 1}, "c": {"c", 2, 3}}
	d := counterDeltas(p, c)
	got := map[string]BlockedDelta{}
	for _, x := range d {
		got[x.Counter] = x
	}
	if len(got) != 2 || got["a"] != (BlockedDelta{"a", 2, 40}) || got["c"] != c["c"] {
		t.Fatalf("%v", got)
	}
	if d := counterDeltas(map[string]BlockedDelta{"a": {"a", 9, 9}}, map[string]BlockedDelta{"a": {"a", 1, 2}}); len(d) != 1 || d[0].Packets != 1 {
		t.Fatalf("reset: %v", d)
	}
}

func TestRecvErrENOBUFS(t *testing.T) {
	old := acctPath
	t.Cleanup(func() { acctPath = old })
	acctPath = filepath.Join(t.TempDir(), "acct")
	os.WriteFile(acctPath, []byte("1\n"), 0o600)
	var out []Line
	clock := time.Unix(1000, 0)
	a := ctEntry{proto: 6, src: netip.MustParseAddr("10.0.0.1"), dst: netip.MustParseAddr("192.0.2.1"), sport: 1, dport: 80}
	b := a
	b.sport = 2
	f := &FlowLog{o: FlowOpts{Scope: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Writer: func(l Line) { out = append(out, l) }}}
	f.notes = rateNote{every: time.Second, now: func() time.Time { return clock }}
	f.open = map[ctKey]ctEntry{a.key(): a}
	f.snap = func() (map[ctKey]ctEntry, error) { return map[ctKey]ctEntry{b.key(): b}, nil }
	if f.recvErr(context.Background(), syscall.ENOBUFS) {
		t.Fatal("ENOBUFS must not stop events")
	}
	if len(out) != 3 || out[0].Event != "note" || out[1].Event != "end" || out[2].Event != "start" || !out[1].Resync || !out[2].Resync || out[2].Sport != 2 {
		t.Fatalf("%+v", out)
	}
	if _, ok := f.open[b.key()]; !ok || len(f.open) != 1 {
		t.Fatal("open not replaced")
	}
	out = nil // within the same second: no new note, resync still runs
	f.snap = func() (map[ctKey]ctEntry, error) { return map[ctKey]ctEntry{}, nil }
	f.recvErr(context.Background(), syscall.ENOBUFS)
	if len(out) != 1 || out[0].Event != "end" {
		t.Fatalf("rate limit: %+v", out)
	}
	out = nil
	clock = clock.Add(2 * time.Second)
	f.recvErr(context.Background(), syscall.ENOBUFS)
	if len(out) != 1 || out[0].Event != "note" || out[0].Msg != "conntrack events lost (ENOBUFS) (1 similar notes suppressed)" {
		t.Fatalf("suppressed count: %+v", out)
	}
	out = nil
	if !f.recvErr(context.Background(), errors.New("boom")) {
		t.Fatal("other errors stop events")
	}
	if len(out) != 1 || out[0].Event != "note" || !strings.Contains(out[0].Msg, "polling: boom") {
		t.Fatalf("fallback note: %+v", out)
	}
}
