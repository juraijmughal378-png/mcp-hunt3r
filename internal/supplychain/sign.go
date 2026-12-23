package supplychain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// SignedInventory is a tool bill of materials with an Ed25519
// signature over the canonical inventory hash. Key management stays
// with the operator: the private key is supplied by the caller
// (env/secret store), never generated or stored by the scanner.
type SignedInventory struct {
	Version       int       `json:"version"`
	InventoryHash string    `json:"inventoryHash"`
	Packages      []Package `json:"packages"`
	PublicKey     string    `json:"publicKey"` // base64 Ed25519
	Signature     string    `json:"signature"` // base64, over InventoryHash bytes
}

// SignInventory signs the canonical inventory hash of pkgs.
func SignInventory(pkgs []Package, key ed25519.PrivateKey) (SignedInventory, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedInventory{}, fmt.Errorf("invalid Ed25519 private key")
	}
	hash := InventoryHash(pkgs)
	sig := ed25519.Sign(key, []byte(hash))
	pub := key.Public().(ed25519.PublicKey)
	return SignedInventory{
		Version: 1, InventoryHash: hash, Packages: pkgs,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyInventory checks the hash matches the packages and the
// signature verifies against the embedded public key. Callers should
// additionally pin the expected public key out of band.
func VerifyInventory(s SignedInventory) error {
	if s.Version != 1 {
		return fmt.Errorf("unsupported signed inventory version %d", s.Version)
	}
	if InventoryHash(s.Packages) != s.InventoryHash {
		return fmt.Errorf("inventory hash mismatch: packages changed since signing")
	}
	pub, err := base64.StdEncoding.DecodeString(s.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key")
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return fmt.Errorf("invalid signature encoding")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(s.InventoryHash), sig) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

// MarshalSignedInventory renders a signed inventory as JSON.
func MarshalSignedInventory(s SignedInventory) ([]byte, error) {
	return json.MarshalIndent(s, "", "  ")
}
