package collect

import (
	"encoding/json"
	"testing"
)

func FuzzDecodePage(f *testing.F) {
	f.Add([]byte(`{"tools":[],"nextCursor":"abc"}`))
	f.Add([]byte(`{"tools":[],"nextCursor":""}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodePage[map[string]any](json.RawMessage(data), "tools")
	})
}
