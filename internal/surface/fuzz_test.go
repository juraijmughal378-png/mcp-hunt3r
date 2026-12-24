package surface

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzScanSurface: the offline scanner eats untrusted dumps; any JSON
// shape must scan without panic, hang or unbounded recursion (nested
// elicitation schemas and icons included).
func FuzzScanSurface(f *testing.F) {
	f.Add([]byte(`{"server":"s","tools":[{"name":"read","description":"read a file"}]}`))
	f.Add([]byte(`{"server":"s","elicitations":[{"message":"hi","requestedSchema":{"type":"object","properties":{"a":{"type":"object","properties":{"password":{"type":"string"}}}}}}]}`))
	f.Add([]byte(`{"server":"s","icons":[{"src":"data:image/svg+xml;base64,PHN2Zz48c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+PC9zdmc+"}]}`))
	f.Add([]byte(`{"server":"s","samplingRequests":[{"maxTokens":999999999,"messages":[{"role":"user","content":"x"}]}]}`))
	f.Add([]byte(strings.Repeat(`{"a":`, 200)))
	f.Fuzz(func(t *testing.T, data []byte) {
		var s ServerSurface
		if json.Unmarshal(data, &s) != nil {
			return
		}
		_ = Scan(s, DefaultOptions())
		_, _ = ParseSamplingWire(data)
		_ = FlattenText(data)
	})
}
