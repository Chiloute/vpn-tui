package dns

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

func rec(calls *[][]string, err error) *Resolvectl {
	return &Resolvectl{Bin: "rc", Run: func(_ context.Context, bin string, a ...string) error {
		*calls = append(*calls, append([]string{bin}, a...))
		return err
	}}
}

func TestApply(t *testing.T) {
	sv := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700::1111")}
	var c [][]string
	if err := rec(&c, nil).Apply(context.Background(), "vpntui0", sv, nil, true); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"rc", "dns", "vpntui0", "1.1.1.1", "2606:4700::1111"}, {"rc", "domain", "vpntui0", "~."}, {"rc", "default-route", "vpntui0", "true"}}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("%v", c)
	}
	c = nil
	rec(&c, nil).Apply(context.Background(), "vpntui0", sv, nil, false)
	want = [][]string{{"rc", "dns", "vpntui0", "1.1.1.1", "2606:4700::1111"}, {"rc", "default-route", "vpntui0", "false"}}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("%v", c)
	}
}

func TestApplyRejects(t *testing.T) {
	var c [][]string
	r := rec(&c, nil)
	if r.Apply(context.Background(), "vpntui0", []netip.Addr{{}}, nil, false) == nil {
		t.Fatal("invalid ip accepted")
	}
	if r.Apply(context.Background(), "a b;x", []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil, false) == nil {
		t.Fatal("bad iface accepted")
	}
	if r.Revert(context.Background(), "-x y") == nil {
		t.Fatal("bad iface accepted")
	}
	if r.Apply(context.Background(), "vpntui0", nil, nil, true) != nil || len(c) != 0 {
		t.Fatalf("empty servers must be a no-op: %v", c)
	}
}

func TestErrorsAndRevert(t *testing.T) {
	var c [][]string
	if rec(&c, errors.New("x")).Apply(context.Background(), "vpntui0", []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil, true) == nil || len(c) != 1 {
		t.Fatal("error not propagated")
	}
	c = nil
	rec(&c, nil).Revert(context.Background(), "vpntui0")
	if !reflect.DeepEqual(c, [][]string{{"rc", "revert", "vpntui0"}}) {
		t.Fatalf("%v", c)
	}
}

func TestResolvectlDomains(t *testing.T) {
	var c [][]string
	r := rec(&c, nil)
	var _ Backend = r
	sv := []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	if err := r.Apply(context.Background(), "vpntui0", sv, []string{"corp.example"}, true); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"rc", "dns", "vpntui0", "10.0.0.1"}, {"rc", "domain", "vpntui0", "~corp.example", "~."}, {"rc", "default-route", "vpntui0", "true"}}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("%v", c)
	}
}

type rcall struct {
	stdin string
	args  []string
}

func rcRec(calls *[]rcall) *Resolvconf {
	return &Resolvconf{Bin: "rc", Run: func(_ context.Context, bin, stdin string, a ...string) error {
		*calls = append(*calls, rcall{stdin, a})
		return nil
	}}
}

func TestResolvconf(t *testing.T) {
	var c []rcall
	r := rcRec(&c)
	var _ Backend = r
	sv := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1")}
	ctx := context.Background()
	r.Apply(ctx, "vpntui0", sv, []string{"a.example", "b.example"}, true)
	r.Apply(ctx, "vpntui0", sv, nil, false)
	r.Revert(ctx, "vpntui0")
	want := []rcall{
		{"nameserver 10.0.0.1\nnameserver fd00::1\nsearch a.example b.example\n", []string{"-a", "vpntui0", "-x"}},
		{"nameserver 10.0.0.1\nnameserver fd00::1\n", []string{"-a", "vpntui0"}},
		{"", []string{"-d", "vpntui0"}},
	}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("%q", c)
	}
}

func TestValidateRejects(t *testing.T) {
	var c []rcall
	r := rcRec(&c)
	ctx := context.Background()
	sv := []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	for _, d := range []string{"a.com\nnameserver 6.6.6.6", "-x.com", "a b", "~.", "", "a..b", "x;y.com"} {
		if r.Apply(ctx, "vpntui0", sv, []string{d}, false) == nil {
			t.Errorf("domain %q accepted", d)
		}
	}
	if r.Apply(ctx, "vpntui0", []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}, nil, false) == nil {
		t.Error("zone accepted")
	}
	if r.Apply(ctx, "a b", sv, nil, false) == nil || r.Revert(ctx, "-x y") == nil || len(c) != 0 {
		t.Error("bad iface accepted")
	}
}

func TestDetect(t *testing.T) {
	ok := func(context.Context, string) error { return nil }
	ko := func(context.Context, string) error { return errors.New("down") }
	if b := Detect("resolvectl", "sh", ok); b == nil || b.Name() != "resolvectl" {
		t.Fatalf("%v", b)
	}
	if b := Detect("resolvectl", "sh", ko); b == nil || b.Name() != "resolvconf" {
		t.Fatalf("%v", b)
	}
	if b := Detect("resolvectl", "/nonexistent/resolvconf", ko); b != nil {
		t.Fatalf("%v", b)
	}
}
