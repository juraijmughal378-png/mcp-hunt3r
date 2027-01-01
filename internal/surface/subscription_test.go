package surface

import (
	"encoding/json"
	"testing"
)

func TestParseSubscriptionFilter(t *testing.T) {
	f := ParseSubscriptionFilter(json.RawMessage(`{"notifications":{"toolsListChanged":true,"promptsListChanged":false,"resourceSubscriptions":["docs://guide"]}}`))
	if !f.Present || !f.Tools || f.Prompts || len(f.URIs) != 1 || len(f.Malformed) != 0 {
		t.Fatalf("parsed filter wrong: %+v", f)
	}
	if !f.Allows("notifications/resources/updated", "docs://guide/intro") {
		t.Fatal("sub-resource not allowed")
	}
	if f.Allows("notifications/resources/updated", "docs://guidebook") {
		t.Fatal("prefix sibling allowed")
	}
	for _, raw := range []string{
		`{"notifications":null}`,
		`{"notifications":{"toolsListChanged":"yes"}}`,
		`{"notifications":{"resourceSubscriptions":[42,""]}}`,
		`not json`,
	} {
		if got := ParseSubscriptionFilter(json.RawMessage(raw)); len(got.Malformed) == 0 {
			t.Fatalf("malformed filter %s accepted: %+v", raw, got)
		}
	}
	// taskIds: exact handles only; malformed field grants nothing.
	f = ParseSubscriptionFilter(json.RawMessage(`{"notifications":{"taskIds":["a","a","b"]}}`))
	if len(f.TaskIDs) != 2 || !f.Allows("notifications/tasks", "a") || f.Allows("notifications/tasks", "aa") {
		t.Fatalf("taskIds parse wrong: %+v", f)
	}
	for _, raw := range []string{
		`{"notifications":{"taskIds":"a"}}`,
		`{"notifications":{"taskIds":["a",42]}}`,
		`{"notifications":{"taskIds":[""]}}`,
	} {
		got := ParseSubscriptionFilter(json.RawMessage(raw))
		if len(got.Malformed) == 0 || len(got.TaskIDs) != 0 {
			t.Fatalf("malformed taskIds %s granted: %+v", raw, got)
		}
	}
	if got := ParseSubscriptionFilter(json.RawMessage(`{}`)); got.Present {
		t.Fatalf("absent filter marked present: %+v", got)
	}
}

func FuzzParseSubscriptionFilter(f *testing.F) {
	f.Add([]byte(`{"notifications":{"toolsListChanged":true}}`))
	f.Add([]byte(`{"notifications":{"taskIds":["a",42]}}`))
	f.Add([]byte(`{"notifications":{"resourceSubscriptions":["a","b"]},"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		filter := ParseSubscriptionFilter(data)
		_ = filter.Allows("notifications/resources/updated", "docs://guide/intro")
		_ = filter.SupersetOf(filter)
		_, _ = SubscriptionID(data)
	})
}
