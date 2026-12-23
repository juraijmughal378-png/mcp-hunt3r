// Package guardproxy wires the guard core into a stdio JSON-RPC
// stream: client requests pass through InspectCall, server results
// through InspectResult, and blocked messages are replaced with a
// JSON-RPC error instead of being forwarded. Lines are size-capped so
// a hostile peer cannot exhaust memory. Pins and the audit log persist
// to disk as JSON/JSONL; audit entries never contain payloads.
package guardproxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

// MaxLineBytes caps one JSON-RPC line in either direction.
const MaxLineBytes = 4 << 20

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
}

// Proxy inspects one direction at a time. ToolForResult maps a
// response id back to the tool that was called; the caller tracks it.
type Proxy struct {
	Guard *guard.Guard
	// Pins, when set, is the approved tool inventory. A tools/list
	// result that drifts from it (changed/added/removed) is a
	// rug-pull signal: reported via OnDrift and, when the guard
	// policy is fail-closed, blocked from reaching the client.
	Pins    guard.PinSet
	OnDrift func([]guard.Finding)
}

// ForwardClient reads client->server lines from in, writes allowed
// lines to out, and answers blocked tools/call requests on reply.
// It returns the number of blocked calls.
func (p *Proxy) ForwardClient(in io.Reader, out, reply io.Writer) (int, error) {
	blocked := 0
	err := scanLines(in, func(line []byte) error {
		var msg rpcMessage
		if json.Unmarshal(line, &msg) == nil && msg.Method == "tools/call" {
			var params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			_ = json.Unmarshal(msg.Params, &params)
			dec := p.Guard.InspectCall(params.Name, params.Arguments)
			if !dec.Allow {
				blocked++
				return writeError(reply, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
		}
		return writeLine(out, line)
	})
	return blocked, err
}

// ForwardServer reads server->client lines, inspecting result text.
// Blocked results are replaced with an error carrying the same id.
func (p *Proxy) ForwardServer(in io.Reader, out io.Writer, toolForID func(id string) string) (int, error) {
	blocked := 0
	err := scanLines(in, func(line []byte) error {
		var msg rpcMessage
		if json.Unmarshal(line, &msg) == nil && len(msg.Result) > 0 && len(msg.ID) > 0 && p.Pins != nil {
			var list struct {
				Tools []guard.Tool `json:"tools"`
			}
			if json.Unmarshal(msg.Result, &list) == nil && len(list.Tools) > 0 {
				if drift := guard.CheckDrift(p.Pins, list.Tools); len(drift) > 0 {
					if p.OnDrift != nil {
						p.OnDrift(drift)
					}
					if p.Guard.Policy.FailClosed {
						blocked++
						return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: tool list drifted from approved pins (rug-pull check)")
					}
				}
			}
		}
		if json.Unmarshal(line, &msg) == nil && len(msg.Result) > 0 && len(msg.ID) > 0 {
			tool := ""
			if toolForID != nil {
				tool = toolForID(string(msg.ID))
			}
			dec := p.Guard.InspectResult(tool, resultText(msg.Result))
			if !dec.Allow {
				blocked++
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
		}
		return writeLine(out, line)
	})
	return blocked, err
}

// resultText extracts human/model-visible text from a tools/call
// result: content[].text plus structured content, falling back to the
// raw JSON so nothing slips past unscanned.
func resultText(raw json.RawMessage) string {
	var res struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent"`
	}
	if json.Unmarshal(raw, &res) != nil {
		return string(raw)
	}
	var parts []string
	for _, c := range res.Content {
		if c.Text != "" {
			parts = append(parts, c.Text)
		}
	}
	if len(res.StructuredContent) > 0 {
		parts = append(parts, string(res.StructuredContent))
	}
	if len(parts) == 0 {
		return string(raw)
	}
	return strings.Join(parts, "\n")
}

func scanLines(in io.Reader, fn func([]byte) error) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), MaxLineBytes)
	for sc.Scan() {
		line := sc.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		if err := fn(append([]byte{}, line...)); err != nil {
			return err
		}
	}
	return sc.Err()
}

func writeLine(w io.Writer, line []byte) error {
	if _, err := w.Write(line); err != nil {
		return err
	}
	_, err := w.Write([]byte("\n"))
	return err
}

func writeError(w io.Writer, id json.RawMessage, message string) error {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	data, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(id),
		"error":   map[string]any{"code": -32001, "message": message},
	})
	if err != nil {
		return err
	}
	return writeLine(w, data)
}

// SavePins persists an approved tool pin set (0600: it is a trust
// anchor, not world-readable config).
func SavePins(path string, pins guard.PinSet) error {
	data, err := json.MarshalIndent(pins, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// LoadPins reads a saved pin set.
func LoadPins(path string) (guard.PinSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var pins guard.PinSet
	if err := json.Unmarshal(data, &pins); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pins, nil
}

// AppendAudit appends audit entries as JSONL (0600). Entries hold
// verdicts and rule IDs only, never payloads.
func AppendAudit(path string, entries []guard.AuditEntry) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}
