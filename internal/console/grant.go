package console

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/transport"
)

const (
	// GrantHeader 携带平台对单个请求的授权。
	GrantHeader = "X-StarBeacon-Console"
	// GrantLifetime 只需覆盖请求到达采集器的时间，另留出两端的时钟偏差。
	GrantLifetime = 2 * time.Minute
	clockSkew     = 2 * time.Minute
	grantSchema   = "StarBeacon/sensor.console.v1\x00"
)

var ErrGrant = errors.New("平台管理授权无效或已过期")

// Grant 说明由谁发起请求、发往哪台采集器。授权绑定注册编号，重新注册后旧授权失效。
type Grant struct {
	TenantID       string    `json:"tenant_id"`
	SensorID       string    `json:"sensor_id"`
	RegistrationID string    `json:"registration_id"`
	Username       string    `json:"username"`
	SourceIP       string    `json:"source_ip,omitempty"`
	RequestID      string    `json:"request_id"`
	ExpiresAt      time.Time `json:"expires_at"`
}

func (g Grant) Sign(key ed25519.PrivateKey) (string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", errors.New("平台签名密钥未配置")
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	signature := ed25519.Sign(key, append([]byte(grantSchema), raw...))
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func ReadGrant(token string, key ed25519.PublicKey, identity transport.SensorIdentity, now time.Time) (Grant, error) {
	var g Grant
	payload, mark, found := strings.Cut(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	signature, signatureErr := base64.RawURLEncoding.DecodeString(mark)
	if !found || err != nil || signatureErr != nil || len(token) > 2048 || len(key) != ed25519.PublicKeySize ||
		!ed25519.Verify(key, append([]byte(grantSchema), raw...), signature) || json.Unmarshal(raw, &g) != nil {
		return Grant{}, ErrGrant
	}
	if (transport.SensorIdentity{TenantID: g.TenantID, SensorID: g.SensorID, RegistrationID: g.RegistrationID}) != identity ||
		now.After(g.ExpiresAt.Add(clockSkew)) || g.ExpiresAt.After(now.Add(GrantLifetime+clockSkew)) || g.Username == "" || !contract.ValidID(g.RequestID) {
		return Grant{}, ErrGrant
	}
	if _, err := netip.ParseAddr(g.SourceIP); g.SourceIP != "" && err != nil {
		return Grant{}, ErrGrant
	}
	return g, nil
}
