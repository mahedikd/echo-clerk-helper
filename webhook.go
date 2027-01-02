package clerkhelper

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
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

// Webhook freshness errors allow HTTP adapters to preserve their existing
// missing/malformed/stale response behavior without reimplementing validation.
var (
	ErrSvixMissingHeaders   = errors.New("missing svix headers")
	ErrSvixInvalidTimestamp = errors.New("invalid svix timestamp")
	ErrSvixStaleTimestamp   = errors.New("stale svix timestamp")
)

const SvixMaxAge = 5 * time.Minute

// VerifySvixWebhook verifies a strict Clerk whsec_ signature and the signed
// timestamp within five minutes of now, in either direction. Use time.Now()
// in production and a fixed clock for tests. Delivery replay/deduplication
// and body limits remain the caller's responsibility.
func VerifySvixWebhook(payload []byte, svixID, svixTimestamp, svixSignature, secret string, now time.Time) error {
	if svixID == "" || svixTimestamp == "" || svixSignature == "" {
		return ErrSvixMissingHeaders
	}
	if !strings.HasPrefix(secret, "whsec_") {
		return errors.New("invalid webhook secret prefix")
	}
	if err := VerifySvixSignature(payload, svixID, svixTimestamp, svixSignature, secret); err != nil {
		return err
	}
	timestamp, err := strconv.ParseInt(svixTimestamp, 10, 64)
	if err != nil || now.IsZero() {
		return ErrSvixInvalidTimestamp
	}
	age := now.Sub(time.Unix(timestamp, 0))
	if age < -SvixMaxAge || age > SvixMaxAge {
		return ErrSvixStaleTimestamp
	}
	return nil
}
