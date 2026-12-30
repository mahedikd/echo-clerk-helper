package clerkhelper

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

// VerifySvixSignature verifies a Clerk webhook request using the Svix
// signature scheme. The secret must be in the form "<prefix>_<base64key>"
// (e.g. "whsec_<key>"). Signed content is "<svixID>.<svixTimestamp>.<payload>"
// HMAC-SHA256'd with the decoded key; any "v1,<sig>" entry in the Svix
// signature header that matches is accepted. Callers must separately enforce
// timestamp freshness and idempotency; this function verifies signatures only.
func VerifySvixSignature(payload []byte, svixID, svixTimestamp, svixSignature, secret string) error {
	if svixID == "" || svixTimestamp == "" || svixSignature == "" {
		return errors.New("missing svix headers")
	}

	prefix, encoded, ok := strings.Cut(secret, "_")
	if !ok || prefix == "" || encoded == "" {
		return errors.New("invalid webhook secret format")
	}
	keyBytes, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("invalid webhook secret base64: %w", err)
	}
	if len(keyBytes) == 0 {
		return errors.New("empty webhook secret")
	}

	mac := hmac.New(sha256.New, keyBytes)
	io.WriteString(mac, svixID+"."+svixTimestamp+".")
	mac.Write(payload)
	expected := mac.Sum(nil)

	for sigPart := range strings.FieldsSeq(svixSignature) {
		encoded, ok := strings.CutPrefix(sigPart, "v1,")
		if !ok {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			continue
		}
		if hmac.Equal(sigBytes, expected) {
			return nil
		}
	}
	return errors.New("invalid webhook signature")
}
