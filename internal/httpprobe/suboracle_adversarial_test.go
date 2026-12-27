package httpprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// adversarialOracleServer: owner reads fine, attacker read denied.
// listenMode controls what B's stream carries:
// hold-update | sibling-update | list-changed | push-content | json-ack
func adversarialOracleServer(t *testing.T, listenMode string) *httptest.Server {
	t.Helper()
	content := map[string]string{}
	for _, c := range testCanaries {
		content[c.URI] = "private " + c.Marker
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
		switch req.Method {
		case "resources/read":
			text, exists := content[req.Params.URI]
			w.Header().Set("Content-Type", "application/json")
			if !exists || !owner {
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
					"error": map[string]any{"code": -32002, "message": "forbidden"}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{"contents": []any{map[string]any{"uri": req.Params.URI, "text": text}}}})
		case "subscriptions/listen":
			uri := ""
			if len(req.Params.Notifications.URIs) > 0 {
				uri = req.Params.Notifications.URIs[0]
			}
			ack := map[string]any{"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
				"params": map[string]any{"notifications": map[string]any{"resourceSubscriptions": []string{uri}}}}
			if listenMode == "json-ack" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(ack)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			send := func(v any) {
				data, _ := json.Marshal(v)
				fmt.Fprintf(w, "data: %s\n\n", data)
				if fl != nil {
					fl.Flush()
				}
			}
			send(ack)
			switch listenMode {
			case "hold-update":
				send(map[string]any{"jsonrpc": "2.0", "method": "notifications/resources/updated",
					"params": map[string]any{"uri": uri}})
				// Hold the stream open until the probe window ends:
				// evidence flushed before the cut must still count.
				<-r.Context().Done()
			case "sibling-update":
				// Prefix sibling is not the canary and not a sub-resource.
				send(map[string]any{"jsonrpc": "2.0", "method": "notifications/resources/updated",
					"params": map[string]any{"uri": uri + "evil"}})
			case "list-changed":
				send(map[string]any{"jsonrpc": "2.0", "method": "notifications/resources/list_changed",
					"params": map[string]any{}})
			case "push-content":
				marker := ""
				for _, c := range testCanaries {
					if c.URI == uri {
						marker = c.Marker
					}
				}
				send(map[string]any{"jsonrpc": "2.0", "method": "notifications/resources/updated",
					"params": map[string]any{"uri": uri, "content": "private " + marker}})
			}
		}
	}))
}

func runAdversarial(t *testing.T, mode string) OracleResult {
	t.Helper()
	srv := adversarialOracleServer(t, mode)
	defer srv.Close()
	owner, attacker := oracleClients(t, srv.URL)
	res, err := ProbeSubscriptionOracle(context.Background(), OracleConfig{
		Server: "s", Owner: owner, Attacker: attacker, Canaries: testCanaries, Wait: 600 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestOracleHoldOpenStreamUpdateStillCounts(t *testing.T) {
	res := runAdversarial(t, "hold-update")
	if res.Verdict != "confirmed" || !res.Runs[0].UpdateReceived {
		t.Fatalf("flushed update on a held-open stream must count: %+v", res)
	}
}

func TestOracleSiblingUpdateAndListChangedDoNotConfirm(t *testing.T) {
	for _, mode := range []string{"sibling-update", "list-changed"} {
		res := runAdversarial(t, mode)
		if res.Verdict == "confirmed" || res.Runs[0].UpdateReceived {
			t.Fatalf("%s must not confirm: %+v", mode, res)
		}
	}
}

func TestOraclePushContentConfirms(t *testing.T) {
	res := runAdversarial(t, "push-content")
	if res.Verdict != "confirmed" || !res.Runs[0].ContentInPush {
		t.Fatalf("marker in push payload must confirm: %+v", res)
	}
}

func TestOracleJSONAckRecognisedButNotConfirmed(t *testing.T) {
	res := runAdversarial(t, "json-ack")
	if !res.Runs[0].Acked {
		t.Fatalf("plain-JSON ack not recognised: %+v", res.Runs[0])
	}
	if res.Verdict == "confirmed" {
		t.Fatalf("ack alone confirmed: %+v", res)
	}
}
