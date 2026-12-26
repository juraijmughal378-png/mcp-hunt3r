package servercard

import "testing"

func FuzzScanCard(f *testing.F) {
	f.Add([]byte(`{"name":"com.acme/x","version":"1","description":"d"}`))
	f.Add([]byte(`{"entries":[{"identifier":"a/b","url":"https://example.com/card.json"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Scan(data)
	})
}
