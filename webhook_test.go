package clerkhelper

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func signSvix(id, ts string, body, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id))
	mac.Write([]byte("."))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestVerifySvixSignature(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	secret := "whsec_" + base64.StdEncoding.EncodeToString(key)
	body := []byte(`{"type":"user.created","data":{}}`)

	t.Run("accepts a valid signature", func(t *testing.T) {
		sig := signSvix("id_1", "1700000000", body, key)
		assert.NoError(t, VerifySvixSignature(body, "id_1", "1700000000", sig, secret))
	})

	t.Run("accepts a signature among multiple", func(t *testing.T) {
		sig := signSvix("id_1", "1700000000", body, key)
		multi := "v1," + base64.StdEncoding.EncodeToString(make([]byte, 32)) + " " + sig
		assert.NoError(t, VerifySvixSignature(body, "id_1", "1700000000", multi, secret))
	})

	t.Run("rejects a tampered body", func(t *testing.T) {
		sig := signSvix("id_1", "1700000000", body, key)
		assert.Error(t, VerifySvixSignature([]byte(`{"type":"user.deleted"}`), "id_1", "1700000000", sig, secret))
	})

	t.Run("rejects a wrong secret", func(t *testing.T) {
		sig := signSvix("id_1", "1700000000", body, []byte("ffffffffffffffffffffffffffffffff"))
		assert.Error(t, VerifySvixSignature(body, "id_1", "1700000000", sig, secret))
	})

	t.Run("rejects missing svix headers", func(t *testing.T) {
		sig := signSvix("id_1", "1700000000", body, key)
		assert.Error(t, VerifySvixSignature(body, "", "", sig, secret))
	})

	t.Run("rejects invalid secret format", func(t *testing.T) {
		sig := signSvix("id_1", "1700000000", body, key)
		assert.Error(t, VerifySvixSignature(body, "id_1", "1700000000", sig, "not-a-secret"))
	})
	t.Run("rejects an empty decoded secret", func(t *testing.T) {
		sig := signSvix("id_1", "1700000000", body, nil)
		assert.Error(t, VerifySvixSignature(body, "id_1", "1700000000", sig, "whsec_"))
		assert.Error(t, VerifySvixSignature(body, "id_1", "1700000000", sig, "whsec_\r\n"))
	})

}

func TestVerifySvixWebhook(t *testing.T) {
	now := time.Unix(1700000000, 0)
	key := []byte("fixture-key-for-webhook")
	secret := "whsec_" + base64.StdEncoding.EncodeToString(key)
	body := []byte(`{"type":"user.updated"}`)
	for _, tc := range []struct {
		name, ts, secret string
		target           error
	}{
		{"now", strconv.FormatInt(now.Unix(), 10), secret, nil},
		{"old boundary", strconv.FormatInt(now.Add(-SvixMaxAge).Unix(), 10), secret, nil},
		{"future boundary", strconv.FormatInt(now.Add(SvixMaxAge).Unix(), 10), secret, nil},
		{"too old", strconv.FormatInt(now.Add(-SvixMaxAge-time.Second).Unix(), 10), secret, ErrSvixStaleTimestamp},
		{"too far ahead", strconv.FormatInt(now.Add(SvixMaxAge+time.Second).Unix(), 10), secret, ErrSvixStaleTimestamp},
		{"malformed timestamp", "not-a-number", secret, ErrSvixInvalidTimestamp},
		{"missing timestamp", "", secret, ErrSvixMissingHeaders},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifySvixWebhook(body, "evt", tc.ts, signSvix("evt", tc.ts, body, key), tc.secret, now)
			if tc.target == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.target)
			}
		})
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	sig := signSvix("evt", ts, body, key)
	assert.Error(t, VerifySvixWebhook(body, "evt", ts, sig, "other_"+base64.StdEncoding.EncodeToString(key), now))
	assert.Error(t, VerifySvixWebhook(append([]byte{}, 'x'), "evt", ts, sig, secret, now))
	assert.ErrorIs(t, VerifySvixWebhook(body, "evt", ts, sig, secret, time.Time{}), ErrSvixInvalidTimestamp)
}
