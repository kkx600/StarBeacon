package probepki

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
)

type Transfer struct {
	ID       string                  `json:"id"`
	TenantID string                  `json:"tenant_id"`
	Settings control.CaptureSettings `json:"settings"`
	Until    time.Time               `json:"expires_at"`
}

func (t Transfer) valid() bool {
	return contract.ValidID(t.ID) && contract.ValidID(t.TenantID) && t.Settings.Validate() == nil && !t.Until.IsZero()
}

func SignTransfer(t Transfer, key ed25519.PrivateKey) (string, error) {
	if !t.valid() || len(key) != ed25519.PrivateKeySize {
		return "", ErrInput
	}
	document, _ := json.Marshal(t)
	raw := "probe-transfer-v1." + base64.RawURLEncoding.EncodeToString(document)
	return raw + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(raw))), nil
}

func ReadTransfer(raw, tenant string, key ed25519.PublicKey, now time.Time) (Transfer, error) {
	var t Transfer
	if len(raw) > 8192 || len(key) != ed25519.PublicKeySize {
		return t, ErrInput
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] != "probe-transfer-v1" {
		return t, ErrInput
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return t, ErrDenied
	}
	document, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || json.Unmarshal(document, &t) != nil || !t.valid() || t.TenantID != tenant || !t.Until.After(now) {
		return t, ErrDenied
	}
	return t, nil
}
