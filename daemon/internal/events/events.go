// Package events broadcasts daemon events and appends them to a jsonl journal.
package events

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
)

const maxDetail = 1024

// zeroHash is the "prev" of the first journal line.
const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

func hashLine(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// chainLine serializes e with its "prev" field, which is journal-only (not part of the RPC schema).
func chainLine(e Event, prev string) ([]byte, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	return append(b[:len(b)-1], fmt.Sprintf(`,"prev":%q}`, prev)...), nil
}

// Event matches $defs/event of the RPC schema.
type Event struct {
	Time    time.Time `json:"time"`
	Profile string    `json:"profile"` // "" is serialized as null
	State   string    `json:"state"`
	Kind    string    `json:"kind"`
	Detail  string    `json:"detail"`
}

func (e Event) MarshalJSON() ([]byte, error) {
	var p *string
	if e.Profile != "" {
		p = &e.Profile
	}
	return json.Marshal(struct {
		Time    time.Time `json:"time"`
		Profile *string   `json:"profile"`
		State   string    `json:"state"`
		Kind    string    `json:"kind"`
		Detail  string    `json:"detail"`
	}{e.Time, p, e.State, e.Kind, e.Detail})
}

func (e *Event) UnmarshalJSON(b []byte) error {
	var v struct {
		Time    time.Time `json:"time"`
		Profile *string   `json:"profile"`
		State   string    `json:"state"`
		Kind    string    `json:"kind"`
		Detail  string    `json:"detail"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*e = Event{Time: v.Time, State: v.State, Kind: v.Kind, Detail: v.Detail}
	if v.Profile != nil {
		e.Profile = *v.Profile
	}
	return nil
}

type Bus struct {
	path string
	mu   sync.Mutex
	subs map[chan Event]struct{}
	last string // hash of the last journal line; "" = not loaded yet
}

// lastHash scans the journal for its last line hash (zeroHash if empty or missing). Caller holds b.mu.
func (b *Bus) lastHash() string {
	if b.last != "" {
		return b.last
	}
	b.last = zeroHash
	if f, err := os.Open(b.path); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, maxLine)
		for sc.Scan() {
			b.last = hashLine(sc.Bytes())
		}
	}
	return b.last
}

// Verify checks the hash chain of the journal and returns the 1-based number of the first
// altered line, or 0 if intact. Unparsable lines and lines without a valid "prev" are altered.
// Limit: removing trailing lines is not detectable.
func Verify(path string) (int, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	want := zeroHash
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, maxLine)
	for sc.Scan() {
		n++
		var v struct {
			Prev string `json:"prev"`
		}
		if json.Unmarshal(sc.Bytes(), &v) != nil || v.Prev != want {
			return n, nil
		}
		want = hashLine(sc.Bytes())
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, nil
}

// NewBus: journalPath "" disables the journal.
func NewBus(journalPath string) *Bus {
	return &Bus{path: journalPath, subs: map[chan Event]struct{}{}}
}

// Publish never blocks: a slow subscriber loses the event.
func (b *Bus) Publish(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	if len(e.Detail) > maxDetail {
		d := e.Detail[:maxDetail]
		for !utf8.ValidString(d) {
			d = d[:len(d)-1]
		}
		e.Detail = d
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" {
		if line, err := chainLine(e, b.lastHash()); err == nil {
			if f, err := os.OpenFile(b.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640); err == nil {
				f.Write(append(line, '\n'))
				f.Close()
				b.last = hashLine(line)
			}
		}
	}
	for c := range b.subs {
		select {
		case c <- e:
		default:
		}
	}
}

func (b *Bus) Subscribe() (<-chan Event, func()) {
	c := make(chan Event, 64)
	b.mu.Lock()
	b.subs[c] = struct{}{}
	b.mu.Unlock()
	return c, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if _, ok := b.subs[c]; ok {
			delete(b.subs, c)
			close(c)
		}
	}
}

const maxLine = 1 << 20

// Purge drops journal entries older than maxAge; unparsable lines are kept. When something is
// dropped, the file starts with a journal_rotated event (carrying the hash of the last dropped
// line) and the kept lines are re-chained behind it.
func (b *Bus) Purge(maxAge time.Duration, now time.Time) (removed int, err error) {
	if b.path == "" {
		return 0, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	f, err := os.Open(b.path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	tmp, err := os.CreateTemp(filepath.Dir(b.path), ".journal-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name()) // no-op after successful rename
	defer tmp.Close()
	w := bufio.NewWriter(tmp)
	cut := now.Add(-maxAge)
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, maxLine)
	var kept [][]byte
	lastRemoved := ""
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Time.Before(cut) {
			removed++
			lastRemoved = hashLine(sc.Bytes())
			continue
		}
		kept = append(kept, append([]byte(nil), sc.Bytes()...))
	}
	if err := sc.Err(); err != nil { // never rewrite from a partial read
		return 0, err
	}
	if removed == 0 {
		return 0, nil
	}
	prev := zeroHash
	emit := func(line []byte) {
		w.Write(line)
		w.WriteByte('\n')
		prev = hashLine(line)
	}
	rot, err := chainLine(Event{Time: now, Kind: "journal_rotated", Detail: "last removed line sha256 " + lastRemoved}, prev)
	if err != nil {
		return 0, err
	}
	emit(rot)
	for _, l := range kept {
		var e Event
		if json.Unmarshal(l, &e) == nil {
			if l, err = chainLine(e, prev); err != nil {
				return 0, err
			}
		} // else: unparsable, kept verbatim; Verify flags it
		emit(l)
	}
	if err := w.Flush(); err != nil {
		return 0, err
	}
	if err := tmp.Chmod(0o640); err != nil {
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp.Name(), b.path); err != nil {
		return 0, err
	}
	b.last = prev
	return removed, nil
}

// Read returns the last `limit` entries with Time >= since, oldest first.
func (b *Bus) Read(since time.Time, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 1000
	}
	if b.path == "" {
		return nil, nil
	}
	b.mu.Lock()
	f, err := os.Open(b.path)
	b.mu.Unlock()
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, maxLine)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil && !e.Time.Before(since) {
			out = append(out, e)
		}
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, sc.Err()
}

// RunPurge purges now, then every `every`, until ctx is done.
func (b *Bus) RunPurge(ctx context.Context, maxAge, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := b.Purge(maxAge, time.Now()); err != nil {
			slog.Warn("events purge", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
