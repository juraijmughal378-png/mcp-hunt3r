package httpprobe

import "testing"

// FuzzParseMessages: SSE/JSON response bodies are server-controlled;
// reassembly must never panic on malformed events or batches.
func FuzzParseMessages(f *testing.F) {
	f.Add("text/event-stream", []byte("data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\ndata: {}}\n\n"))
	f.Add("application/json", []byte(`[{"jsonrpc":"2.0","id":1,"result":{}}]`))
	f.Add("text/event-stream", []byte("data: [{\"id\":\"s1\",\"method\":\"roots/list\"}]\n\n"))
	f.Fuzz(func(t *testing.T, contentType string, body []byte) {
		_ = parseMessages(contentType, body)
	})
}
