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
	if got := ParseSubscriptionFilter(json.RawMessage(`{}`)); got.Present {
		t.Fatalf("absent filter marked present: %+v", got)
	}
}

func FuzzParseSubscriptionFilter(f *testing.F) {
	f.Add([]byte(`{"notifications":{"toolsListChanged":true}}`))
	f.Add([]byte(`{"notifications":{"resourceSubscriptions":["a","b"]},"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		filter := ParseSubscriptionFilter(data)
		_ = filter.Allows("notifications/resources/updated", "docs://guide/intro")
		_ = filter.SupersetOf(filter)
		_, _ = SubscriptionID(data)
	})
}
