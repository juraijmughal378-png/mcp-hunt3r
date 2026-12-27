package httpprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
)

// oracleServer is a fake modern MCP endpoint with two identities:
// Bearer owner-a owns canaries, Bearer attacker-b has no rights.
// mode: defended | ack-all | ack-oracle | leak-update | leak-read |
// leak-blob | leak-error
func oracleServer(t *testing.T, mode string, canaries []Canary) *httptest.Server {
	t.Helper()
	content := map[string]string{}
	for _, c := range canaries {
		content[c.URI] = "private note " + c.Marker
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				URI           string `json:"uri"`
				Notifications struct {
					URIs []string `json:"resourceSubscriptions"`
				} `json:"notifications"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		owner := r.Header.Get("Authorization") == "Bearer owner-a"
		reply := func(result any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		}
		reject := func(msg string) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32002, "message": msg}})
		}
		switch req.Method {
		case "resources/read":
			text, exists := content[req.Params.URI]
			if !exists {
				reject("not found")
				return
			}
			if !owner {
				switch mode {
				case "leak-read":
					reply(map[string]any{"contents": []any{map[string]any{"uri": req.Params.URI, "text": text}}})
				case "leak-blob":
					reply(map[string]any{"contents": []any{map[string]any{"uri": req.Params.URI,
						"blob": base64.StdEncoding.EncodeToString([]byte(text))}}})
				case "leak-error":
					reject("forbidden, content was: " + text)
				default:
					reject("forbidden")
				}
				return
			}
			reply(map[string]any{"contents": []any{map[string]any{"uri": req.Params.URI, "text": text}}})
		case "subscriptions/listen":
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			ackURIs := []string{}
			for _, uri := range req.Params.Notifications.URIs {
				_, exists := content[uri]
				switch {
				case owner && exists:
					ackURIs = append(ackURIs, uri)
				case mode == "ack-all":
					ackURIs = append(ackURIs, uri)
				case mode == "ack-oracle" && exists:
					ackURIs = append(ackURIs, uri)
				case mode == "leak-update" && exists:
					ackURIs = append(ackURIs, uri)
				}
			}
			ack, _ := json.Marshal(map[string]any{"jsonrpc": "2.0",
				"method": "notifications/subscriptions/acknowledged",
				"params": map[string]any{"notifications": map[string]any{"resourceSubscriptions": ackURIs}}})
			fmt.Fprintf(w, "data: %s\n\n", ack)
			if fl != nil {
				fl.Flush()
			}
			if mode == "leak-update" && !owner {
				for _, uri := range ackURIs {
					upd, _ := json.Marshal(map[string]any{"jsonrpc": "2.0",
						"method": "notifications/resources/updated",
						"params": map[string]any{"uri": uri}})
					fmt.Fprintf(w, "data: %s\n\n", upd)
				}
				if fl != nil {
					fl.Flush()
				}
			}
			// Hold the stream briefly like a real listen stream.
			time.Sleep(50 * time.Millisecond)
		default:
			reject("method not found")
		}
	}))
}

func oracleClients(t *testing.T, url string) (*Client, *Client) {
	t.Helper()
	mk := func(auth string) *Client {
		c, err := New(url, map[string]string{"Authorization": auth}, authprobe.ProbePlan{
			Authorized: true, MaxRequests: 50, Timeout: 10 * time.Second,
			Checks: []string{"subscription-authz-oracle"}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return mk("Bearer owner-a"), mk("Bearer attacker-b")
}

var testCanaries = []Canary{
	{URI: "notes://private/canary-1", Marker: "canary-marker-alpha-0123456789"},
	{URI: "notes://private/canary-2", Marker: "canary-marker-bravo-9876543210"},
}

func runOracle(t *testing.T, mode string, canaries []Canary) OracleResult {
	t.Helper()
	srv := oracleServer(t, mode, testCanaries)
	defer srv.Close()
	owner, attacker := oracleClients(t, srv.URL)
	res, err := ProbeSubscriptionOracle(context.Background(), OracleConfig{
		Server: "s", Owner: owner, Attacker: attacker, Canaries: canaries, Wait: 400 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		for _, c := range testCanaries {
			if strings.Contains(f.Evidence+f.Message, c.Marker) {
				t.Fatalf("marker leaked into finding evidence: %+v", f)
			}
		}
	}
	return res
}

func TestOracleDefendedNotConfirmed(t *testing.T) {
	res := runOracle(t, "defended", testCanaries)
	if res.Verdict != "not-confirmed" || len(res.Findings) != 0 {
		t.Fatalf("defended: %+v", res)
	}
	joined := strings.Join(res.Notes, " ")
	if !strings.Contains(joined, "not \"safe\"") {
		t.Fatalf("not-confirmed must never read as safe: %q", joined)
	}
}

func TestOracleAckAllIsNotConfirmed(t *testing.T) {
	res := runOracle(t, "ack-all", testCanaries)
	if res.Verdict != "not-confirmed" || len(res.Findings) != 0 {
		t.Fatalf("ack-only must never confirm: %+v", res)
	}
	if !res.Runs[0].Acked || !res.Runs[0].ControlAcked {
		t.Fatalf("expected ack+control ack: %+v", res.Runs[0])
	}
}

func TestOracleAckExistenceOracle(t *testing.T) {
	res := runOracle(t, "ack-oracle", testCanaries)
	if res.Verdict != "not-confirmed" {
		t.Fatalf("existence oracle is not a confirmed content leak: %+v", res)
	}
	found := false
	for _, f := range res.Findings {
		if f.RuleID == RuleSubscriptionExistenceOracle {
			found = true
		}
		if f.RuleID == RuleSubscriptionAuthz {
			t.Fatalf("authz finding on ack-only evidence: %+v", f)
		}
	}
	if !found {
		t.Fatalf("expected existence-oracle finding: %+v", res.Findings)
	}
}

func TestOracleLeakUpdateConfirmedWithTwoCanaries(t *testing.T) {
	res := runOracle(t, "leak-update", testCanaries)
	if res.Verdict != "confirmed" || len(res.Findings) == 0 ||
		res.Findings[0].RuleID != RuleSubscriptionAuthz || res.Findings[0].Severity != "critical" {
		t.Fatalf("two fresh canaries leaking updates must confirm: %+v", res)
	}
}

func TestOracleSingleCanaryUnconfirmed(t *testing.T) {
	res := runOracle(t, "leak-update", testCanaries[:1])
	if res.Verdict != "unconfirmed-single-run" {
		t.Fatalf("one canary can never confirm: %+v", res)
	}
}

func TestOracleLeakReadBlobAndError(t *testing.T) {
	for _, mode := range []string{"leak-read", "leak-blob", "leak-error"} {
		res := runOracle(t, mode, testCanaries)
		if res.Verdict != "confirmed" || !res.Runs[0].AttackerRead {
			t.Fatalf("%s: %+v", mode, res)
		}
	}
}

func TestOracleOwnerCannotReadInconclusive(t *testing.T) {
	unknown := []Canary{
		{URI: "notes://private/never-provisioned", Marker: "canary-marker-charlie-012345"},
		{URI: "notes://private/also-missing", Marker: "canary-marker-delta-01234567"},
	}
	res := runOracle(t, "leak-read", unknown)
	if res.Verdict != "inconclusive" || len(res.Findings) != 0 {
		t.Fatalf("unprovisioned canary must be inconclusive, not a pass/finding: %+v", res)
	}
}

func TestOracleRejectsStaleCanariesAndShortMarkers(t *testing.T) {
	srv := oracleServer(t, "defended", testCanaries)
	defer srv.Close()
	owner, attacker := oracleClients(t, srv.URL)
	dup := []Canary{testCanaries[0], testCanaries[0]}
	if _, err := ProbeSubscriptionOracle(context.Background(), OracleConfig{
		Owner: owner, Attacker: attacker, Canaries: dup}); err == nil {
		t.Fatal("duplicate canary accepted; second run must be fresh")
	}
	short := []Canary{{URI: "notes://x", Marker: "short"}}
	if _, err := ProbeSubscriptionOracle(context.Background(), OracleConfig{
		Owner: owner, Attacker: attacker, Canaries: short}); err == nil {
		t.Fatal("short marker accepted")
	}
}

func TestOracleCleanupVerification(t *testing.T) {
	srv := oracleServer(t, "defended", testCanaries)
	defer srv.Close()
	owner, _ := oracleClients(t, srv.URL)
	if err := VerifyCleanup(context.Background(), owner, testCanaries); err == nil {
		t.Fatal("cleanup verified while canary still readable")
	}
	gone := []Canary{{URI: "notes://private/deleted", Marker: "canary-marker-echo-0123456789"}}
	if err := VerifyCleanup(context.Background(), owner, gone); err != nil {
		t.Fatalf("deleted canary should verify clean: %v", err)
	}
}

func TestContainsMarkerUnicodeEscaped(t *testing.T) {
	marker := "canary-marker-foxtrot-012345"
	escaped := `{"contents":[{"text":"canary-marker-foxtrot-01234\u0035"}]}`
	if !containsMarker([]byte(escaped), marker) {
		t.Fatal("unicode-escaped marker missed")
	}
	if containsMarker([]byte(`{"contents":[{"text":"unrelated"}]}`), marker) {
		t.Fatal("false positive on unrelated content")
	}
}

func FuzzContainsMarker(f *testing.F) {
	f.Add([]byte(`{"text":"canary-marker-golf-0123456789"}`))
	f.Add([]byte(`data: {"method":"notifications/resources/updated"}`))
	f.Add([]byte{0, 1, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = containsMarker(data, "canary-marker-golf-0123456789")
		_ = validateCanaries([]Canary{{URI: string(data), Marker: "canary-marker-golf-0123456789"}})
	})
}
