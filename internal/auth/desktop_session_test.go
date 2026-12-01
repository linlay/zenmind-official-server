package auth

import (
	"testing"
	"time"
)

func TestDesktopJWTDoesNotExposeLoginSession(t *testing.T) {
	signer := newIdentityJWTSigner(testDesktopJWTConfig(t))
	now := time.Now().UTC()
	for _, issued := range []time.Time{now, now.Add(time.Minute)} {
		result, err := signer.issue("user", "account-subject", issued)
		if err != nil {
			t.Fatal(err)
		}
		claims := decodeTestJWTClaims(t, result.Token)
		if _, exists := claims["session_started_at_ms"]; exists {
			t.Fatal("Desktop JWT includes the website login session start")
		}
		if claims["iat"] != float64(issued.Unix()) {
			t.Fatal("Desktop JWT does not reflect the issuance time")
		}
	}
}
