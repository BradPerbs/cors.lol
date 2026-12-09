package secrets

import (
	"os"
	"testing"
)

func TestDecryptNodeCrossCompatibility(t *testing.T) {
	key := DeriveKey("", "postgres://u:p@h:5432/db")
	// Optionally verify a live ciphertext encrypted by Node.js in CROSS_CIPHERTEXT
	if ct := os.Getenv("CROSS_CIPHERTEXT"); ct != "" {
		plain, err := Decrypt(key, ct)
		if err != nil {
			t.Fatalf("failed to decrypt Node.js ciphertext: %v", err)
		}
		if plain != "my-cross-lang-secret-value-2026!" {
			t.Fatalf("plaintext mismatch: got %q", plain)
		}
	}

	enc, err := Encrypt(key, "roundtrip-check-42")
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	dec, err := Decrypt(key, enc)
	if err != nil || dec != "roundtrip-check-42" {
		t.Fatalf("decrypt failed: got %q err=%v", dec, err)
	}
}
