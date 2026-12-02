package packetanalysis

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrivateKeyReferenceBindsCaseActorDigestExpiryAndRevocation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	keys, err := OpenKeyReferences(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Close()
	request := DecryptionRequest{CaseID: "case_a", SampleID: "capture_a", Reference: "opaque_reference_a"}
	now := time.Now().UTC()
	material := []byte("CLIENT_HANDSHAKE_TRAFFIC_SECRET " + strings.Repeat("0a", 32) + " " + strings.Repeat("ba", 32) + "\n")
	grant := KeyGrant{TenantID: "tenant_a", ActorID: "admin_a", CaseID: request.CaseID, CaptureSHA256: strings.Repeat("c", 64),
		KeySHA256: digest(material), ExpiresAt: now.Add(time.Hour)}
	manifest := filepath.Join(dir, request.Reference+".json")
	keyPath := filepath.Join(dir, request.Reference+".keylog")
	data, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, material, 0600); err != nil {
		t.Fatal(err)
	}
	authorized, err := keys.Authorize(request, grant.TenantID, grant.ActorID, now)
	if err != nil || authorized.CaptureSHA256 != grant.CaptureSHA256 {
		t.Fatal("有效案件授权未接受", err)
	}
	if actual, err := keys.Load(request, authorized, now); err != nil || digest(actual) != grant.KeySHA256 {
		t.Fatal("密钥快照未核对", err)
	}
	if _, err := keys.Authorize(request, "tenant_b", grant.ActorID, now); !errors.Is(err, ErrKeyReference) {
		t.Fatal("跨租户引用未拒绝", err)
	}
	if _, err := keys.Load(request, authorized, now.Add(2*time.Hour)); !errors.Is(err, ErrKeyReference) {
		t.Fatal("过期授权未拒绝", err)
	}
	if err := os.WriteFile(keyPath, append(material, '#'), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Load(request, authorized, now); !errors.Is(err, ErrKeyReference) {
		t.Fatal("被修改的密钥材料未拒绝", err)
	}
	if err := os.Remove(manifest); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Load(request, authorized, now); !errors.Is(err, ErrKeyReference) {
		t.Fatal("撤销后仍读取密钥", err)
	}
}
