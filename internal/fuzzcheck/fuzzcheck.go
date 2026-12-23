// Package fuzzcheck holds the capped parsers that face untrusted MCP
// protocol input, plus their native Go fuzz targets.
//
// The protocol fuzzer is for robustness of MCP-HUNT3R's own parsers
// (probe responses, tools/list dumps, config files), not for attacking
// servers: inputs are size-capped before parsing, nesting is bounded,
// and nothing here opens a connection. That keeps it from being usable
// as a denial-of-service tool against third parties.
package fuzzcheck

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Caps bound every parse.
const (
	MaxInputBytes = 1 << 20 // 1 MiB
	MaxDepth      = 64
	MaxNodes      = 65536
)

// ParseJSONRPC parses one JSON-RPC message with hard caps. It returns
// the method and id when present; malformed or oversized input is an
// error, never a panic.
func ParseJSONRPC(data []byte) (method string, id json.RawMessage, err error) {
	if len(data) > MaxInputBytes {
		return "", nil, fmt.Errorf("input exceeds %d bytes", MaxInputBytes)
	}
	if err := checkNesting(data); err != nil {
		return "", nil, err
	}
	var msg struct {
		JSONRPC string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		ID      json.RawMessage `json:"id"`
		Params  json.RawMessage `json:"params"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&msg); err != nil {
		return "", nil, err
	}
	return msg.Method, msg.ID, nil
}

// ParseToolsList parses a tools/list result with caps, returning tool
// names. Schemas are validated as JSON but not interpreted here.
func ParseToolsList(data []byte) ([]string, error) {
	if len(data) > MaxInputBytes {
		return nil, fmt.Errorf("input exceeds %d bytes", MaxInputBytes)
	}
	if err := checkNesting(data); err != nil {
		return nil, err
	}
	var payload struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
		NextCursor string `json:"nextCursor"`
	}
	// Accept both a bare result and a JSON-RPC envelope.
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(data, &envelope); err == nil && len(envelope.Result) > 0 {
		data = envelope.Result
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, err
	}
	if len(payload.Tools) > 4096 {
		return nil, fmt.Errorf("too many tools: %d", len(payload.Tools))
	}
	names := make([]string, 0, len(payload.Tools))
	for _, t := range payload.Tools {
		if len(t.InputSchema) > 0 && !json.Valid(t.InputSchema) {
			return nil, fmt.Errorf("tool %q has invalid inputSchema JSON", t.Name)
		}
		names = append(names, t.Name)
	}
	return names, nil
}

// checkNesting bounds bracket depth and node count before decoding, so
// hostile nesting cannot exhaust the stack or memory.
func checkNesting(data []byte) error {
	depth, nodes := 0, 0
	inString, escaped := false, false
	for _, b := range data {
		if inString {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
			nodes++
		case '{', '[':
			depth++
			nodes++
			if depth > MaxDepth {
				return fmt.Errorf("nesting exceeds %d", MaxDepth)
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return fmt.Errorf("unbalanced brackets")
			}
		case ',', ':':
			nodes++
		}
		if nodes > MaxNodes {
			return fmt.Errorf("node count exceeds %d", MaxNodes)
		}
	}
	return nil
}
