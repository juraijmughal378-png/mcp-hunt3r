package supplychain

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestSignAndVerifyInventory(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkgs := []Package{{Server: "docs", Ecosystem: "npm", Name: "@example/docs-mcp", Version: "1.4.2"}}
	signed, err := SignInventory(pkgs, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyInventory(signed); err != nil {
		t.Fatalf("verify: %v", err)
	}
	tampered := signed
	tampered.Packages = []Package{{Server: "docs", Ecosystem: "npm", Name: "@example/docs-mcp", Version: "9.9.9"}}
	if err := VerifyInventory(tampered); err == nil {
		t.Fatal("tampered inventory must not verify")
	}
}
