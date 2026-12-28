//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestTLSKeysAreSealedTenantScopedAndExpire(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, other, password := store.RandomID("it_tls_"), store.RandomID("it_tls_b_"), store.Token()
	for _, name := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, f.Owner, name, "会话密钥验收", name, password, "admin"))
	}
	vault, err := secrets.New(store.Token())
	require(t, err)
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, Vault: vault}, tenant, password)
	foreign := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, Vault: vault}, other, password)
	// 内容超过单段加密上限，核对分段保存后能完整还原。
	var log strings.Builder
	secret := strings.Repeat("ab", 48)
	for i := range 700 {
		log.WriteString("CLIENT_RANDOM " + strings.Repeat("0", 60) + string("0123456789abcdef"[i>>8&15]) + string("0123456789abcdef"[i>>4&15]) + string("0123456789abcdef"[i&15]) + "0 " + secret + "\n")
	}
	input := map[string]any{"name": "浏览器密钥", "content": log.String() + "无法识别\n", "days": 30}
	var batch struct {
		ID      string
		Keys    int
		Skipped int
	}
	client.request("POST", "/tls-keys", "", input, &batch, 201)
	if batch.Keys != 700 || batch.Skipped != 1 {
		t.Fatal("导入数量不正确", batch)
	}
	client.request("POST", "/tls-keys", "", input, nil, 409)
	client.request("POST", "/tls-keys", "", map[string]any{"name": "私钥", "content": "-----BEGIN PRIVATE KEY-----", "days": 30}, nil, 400)
	client.request("POST", "/tls-keys", "", map[string]any{"name": "期限", "content": log.String(), "days": 181}, nil, 400)
	keys, err := f.Runtime.TLSKeys(ctx, tenant, vault)
	require(t, err)
	if strings.Count(string(keys), "\n") != 700 || !strings.Contains(string(keys), secret) {
		t.Fatal("会话密钥没有完整还原", len(keys))
	}
	var sealed string
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT array_to_string(sealed,'') FROM tls_key_batches WHERE tenant_id=$1`, tenant).Scan(&sealed))
	if sealed == "" || strings.Contains(sealed, secret) {
		t.Fatal("会话密钥没有加密保存")
	}
	var page struct {
		Items []struct {
			ID        string
			CreatedBy string `json:"created_by"`
		}
	}
	client.request("GET", "/tls-keys", "", nil, &page, 200)
	if len(page.Items) != 1 || page.Items[0].CreatedBy != tenant {
		t.Fatal("批次目录不正确", page)
	}
	foreign.request("GET", "/tls-keys", "", nil, &page, 200)
	if len(page.Items) != 0 {
		t.Fatal("读到了其他租户的会话密钥", page)
	}
	foreign.request("DELETE", "/tls-keys/"+batch.ID, "", nil, nil, 404)
	_, err = f.Owner.Pool.Exec(ctx, `UPDATE tls_key_batches SET expires_at=now() WHERE tenant_id=$1`, tenant)
	require(t, err)
	if keys, err = f.Runtime.TLSKeys(ctx, tenant, vault); err != nil || len(keys) != 0 {
		t.Fatal("到期的会话密钥仍可使用", err)
	}
	client.request("DELETE", "/tls-keys/"+batch.ID, "", nil, nil, 200)
	var audits int
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action IN ('pcap.tls_keys.import','pcap.tls_keys.delete') AND object_id=$2`, tenant, batch.ID).Scan(&audits))
	if audits != 2 {
		t.Fatal("导入和删除没有写入审计", audits)
	}
}
