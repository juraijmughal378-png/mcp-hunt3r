// Package pin implements rug-pull protection: hash every tool's
// full model/client-visible identity (title, description, input and
// output schemas, annotations, icons, _meta) at approval time,
// verify later, and refuse silently-changed tools until a human
// re-approves. Lock version 2 hashes canonically (key order and
// whitespace do not count as changes); version 1 locks still verify
// against the legacy name+description+raw-schema hash, but only a
// re-pin to v2 covers the extra fields.
package pin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

type Lock struct {
	Version int               `json:"version"`
	Tools   map[string]string `json:"tools"` // server/tool -> sha256 hex
}

func HashTool(t config.Tool) string {
	h := sha256.New()
	for _, part := range []string{t.Name, t.Title, t.Description,
		canonical(t.InputSchema), canonical(t.OutputSchema),
		canonical(t.Annotations), canonical(t.Icons), canonical(t.Meta)} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// hashToolV1 is the legacy lock format, kept so old locks verify
// instead of flagging every tool as changed on upgrade.
func hashToolV1(t config.Tool) string {
	h := sha256.New()
	h.Write([]byte(t.Name))
	h.Write([]byte{0})
	h.Write([]byte(t.Description))
	h.Write([]byte{0})
	h.Write(t.InputSchema)
	return hex.EncodeToString(h.Sum(nil))
}

// canonical re-encodes JSON with sorted keys so reformatting a
// schema is not a rug pull; unparseable JSON hashes as-is.
func canonical(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return string(raw)
	}
	out, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(out)
}

func Key(t config.Tool) string {
	if t.Server != "" {
		return t.Server + "/" + t.Name
	}
	return t.Name
}

func Create(tools []config.Tool) *Lock {
	l := &Lock{Version: 2, Tools: map[string]string{}}
	for _, t := range tools {
		l.Tools[Key(t)] = HashTool(t)
	}
	return l
}

func (l *Lock) Save(path string) error {
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func Load(path string) (*Lock, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l Lock
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &l, nil
}

type Change struct {
	Tool string `json:"tool"`
	Kind string `json:"kind"` // changed | added | removed
}

// Verify compares current tools against the lock. Any change is a
// potential rug pull and must be re-approved by a human.
func (l *Lock) Verify(tools []config.Tool) []Change {
	var out []Change
	seen := map[string]bool{}
	for _, t := range tools {
		k := Key(t)
		seen[k] = true
		old, ok := l.Tools[k]
		if !ok {
			out = append(out, Change{k, "added"})
		} else if old != HashTool(t) && !(l.Version < 2 && old == hashToolV1(t)) {
			out = append(out, Change{k, "changed"})
		}
	}
	for k := range l.Tools {
		if !seen[k] {
			out = append(out, Change{k, "removed"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tool < out[j].Tool })
	return out
}
