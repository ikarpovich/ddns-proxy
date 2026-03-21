package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

func MatchToken(raw string, token string, tokenHash string) bool {
	if token != "" {
		return subtle.ConstantTimeCompare([]byte(raw), []byte(token)) == 1
	}
	if strings.HasPrefix(tokenHash, "sha256:") {
		hash := sha256.Sum256([]byte(raw))
		got := hex.EncodeToString(hash[:])
		expected := strings.TrimPrefix(tokenHash, "sha256:")
		return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
	}
	return bcrypt.CompareHashAndPassword([]byte(tokenHash), []byte(raw)) == nil
}
