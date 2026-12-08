package evidence

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ManifestName is the per-session append-only record of sealed files.
const ManifestName = "manifest.jsonl"

// Meta holds the capture parameters recorded next to each sealed file.
type Meta struct {
	Iface          string    `json:"iface,omitempty"`
	Filter         string    `json:"filter,omitempty"`
	Snaplen        int       `json:"snaplen,omitempty"`
	TcpdumpVersion string    `json:"tcpdump_version,omitempty"`
	Profile        string    `json:"profile,omitempty"`
	LHost          string    `json:"lhost,omitempty"`
	Start          time.Time `json:"start,omitzero"`
	End            time.Time `json:"end,omitzero"`
}

// Entry is one manifest line: Event is "sealed" or "purged".
type Entry struct {
	Event string `json:"event"`
	Sealed
	Meta
	PurgedAt time.Time `json:"purged_at,omitzero"`
}

// AppendManifest appends one JSON line to dir/manifest.jsonl and fsyncs it.
func AppendManifest(dir string, e Entry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, ManifestName), os.O_WRONLY|os.O_APPEND|os.O_CREATE|oNofollow, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ReadManifest returns all entries of dir/manifest.jsonl.
func ReadManifest(dir string) ([]Entry, error) {
	f, err := os.Open(filepath.Join(dir, ManifestName))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for n := 1; sc.Scan(); n++ {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("manifest line %d: %w", n, err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}
