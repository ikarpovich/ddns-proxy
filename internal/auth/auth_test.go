package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestMatchTokenRaw(t *testing.T) {
	if !MatchToken("abc", "abc", "") {
		t.Fatal("expected raw token match")
	}
	if MatchToken("abc", "nope", "") {
		t.Fatal("expected raw token mismatch")
	}
}

func TestMatchTokenSHA256(t *testing.T) {
	h := sha256.Sum256([]byte("abc"))
	hash := "sha256:" + hex.EncodeToString(h[:])
	if !MatchToken("abc", "", hash) {
		t.Fatal("expected sha256 token match")
	}
	if MatchToken("def", "", hash) {
		t.Fatal("expected sha256 token mismatch")
	}
}

func TestMatchTokenBcrypt(t *testing.T) {
	h, err := bcrypt.GenerateFromPassword([]byte("abc"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("generate hash: %v", err)
	}
	if !MatchToken("abc", "", string(h)) {
		t.Fatal("expected bcrypt token match")
	}
	if MatchToken("def", "", string(h)) {
		t.Fatal("expected bcrypt token mismatch")
	}
}
