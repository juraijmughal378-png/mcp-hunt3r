package httpprobe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// transportServer builds a fake MCP endpoint. modern answers
// server/discover; strict enforces Origin 403 and header/body
// agreement with 400/-32020.
func transportServer(t *testing.T, modern, strict bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if strict {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = w.Write([]byte("data: {}\n\n"))
			return
		}
		var req struct {
			ID     int            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reject := func(status, code int) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": code, "message": "rejected"}})
		}
		if strict && r.Header.Get("Origin") == probeOrigin {
			reject(http.StatusForbidden, -32000)
			return
		}
		if req.Method == "server/discover" && !modern {
			reject(http.StatusNotFound, -32601)
			return
		}
		if strict && modern {
			meta, _ := req.Params["_meta"].(map[string]any)
			metaVersion, _ := meta["io.modelcontextprotocol/protocolVersion"].(string)
			if r.Header.Get("MCP-Protocol-Version") != metaVersion ||
				(r.Header.Get("Mcp-Method") != "" && r.Header.Get("Mcp-Method") != req.Method) ||
				(req.Method == "prompts/get" && r.Header.Get("Mcp-Name") != req.Params["name"]) {
				reject(http.StatusBadRequest, -32020)
				return
			}
		}
		if req.Method == "prompts/get" {
			reject(http.StatusOK, -32602)
			return
		}
		if strict && modern {
			switch req.Method {
			case "ping", "logging/setLevel", "resources/subscribe":
				reject(http.StatusOK, -32601)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
			"result": map[string]any{"tools": []any{}}})
	}))
}

func probeTransport(t *testing.T, srv *httptest.Server) (map[string]int, []string) {
	t.Helper()
	c, err := New(srv.URL, nil, plan())
	if err != nil {
		t.Fatal(err)
	}
	findings, notChecked := c.ProbeTransport(context.Background(), "s")
	rules := map[string]int{}
	for _, f := range findings {
		rules[f.RuleID]++
	}
	return rules, notChecked
}

func TestProbeTransportBadModernServer(t *testing.T) {
	srv := transportServer(t, true, false)
	defer srv.Close()
	rules, _ := probeTransport(t, srv)
	if rules[RuleOrigin] != 1 {
		t.Fatalf("want 1 origin finding, got %v", rules)
	}
	if rules[RuleProtocolAnomaly] != 1 {
		t.Fatalf("want 1 protocol anomaly (GET 200), got %v", rules)
	}
	if rules[RuleHeaderMismatch] != 3 {
		t.Fatalf("want 3 header-mismatch findings (method, version, name), got %v", rules)
	}
	if rules[RuleEraConfusion] != 3 {
		t.Fatalf("want 3 era-confusion findings (ping, logging/setLevel, resources/subscribe), got %v", rules)
	}
}

func TestProbeTransportGoodModernServer(t *testing.T) {
	srv := transportServer(t, true, true)
	defer srv.Close()
	rules, notChecked := probeTransport(t, srv)
	if len(rules) != 0 {
		t.Fatalf("strict modern server must be clean, got %v", rules)
	}
	if len(notChecked) != 0 {
		t.Fatalf("strict modern server: everything checked, got %v", notChecked)
	}
}

func TestProbeTransportLegacyServerOriginOnly(t *testing.T) {
	srv := transportServer(t, false, false)
	defer srv.Close()
	rules, notChecked := probeTransport(t, srv)
	if rules[RuleOrigin] != 1 || rules[RuleHeaderMismatch] != 0 {
		t.Fatalf("legacy server judged on Origin only, got %v", rules)
	}
	joined := strings.Join(notChecked, " ")
	if !strings.Contains(joined, "header/body routing not checked") {
		t.Fatalf("legacy header skip must be disclosed, got %v", notChecked)
	}
}

func TestProbeTransportAuthWallInconclusive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	rules, notChecked := probeTransport(t, srv)
	if len(rules) != 0 {
		t.Fatalf("auth wall must not produce findings, got %v", rules)
	}
	if !strings.Contains(strings.Join(notChecked, " "), "inconclusive") {
		t.Fatalf("auth wall must be inconclusive, got %v", notChecked)
	}
}

func TestProbeTransportWrongContentType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if r.Header.Get("Origin") == probeOrigin {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
			"result": map[string]any{"tools": []any{}}})
	}))
	defer srv.Close()
	rules, _ := probeTransport(t, srv)
	if rules[RuleProtocolAnomaly] == 0 {
		t.Fatalf("wrong Content-Type must be an anomaly, got %v", rules)
	}
}
