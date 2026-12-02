// Package testtuf 构建带真实签名的临时规则来源夹具。
package testtuf

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const Rules = `alert tcp any any -> any any (msg:"规则来源验收"; sid:1000501; rev:1;)`

func signed[T metadata.Roles](t *testing.T, value *metadata.Metadata[T], signer signature.Signer) []byte {
	t.Helper()
	if _, err := value.Sign(signer); err != nil {
		t.Fatal(err)
	}
	data, err := value.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func Root(t *testing.T) ([]byte, signature.Signer) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signature.LoadSigner(private, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	key, err := metadata.KeyFromPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	root := metadata.Root(time.Now().Add(time.Hour))
	root.Signed.ConsistentSnapshot = false
	for _, role := range []string{"root", "timestamp", "snapshot", "targets"} {
		if err := root.Signed.AddKey(key, role); err != nil {
			t.Fatal(err)
		}
	}
	return signed(t, root, signer), signer
}

func Repository(t *testing.T, signer signature.Signer, version int64) map[string][]byte {
	t.Helper()
	expires := time.Now().Add(time.Hour)
	targets := metadata.Targets(expires)
	targets.Signed.Version = version
	file, err := metadata.TargetFile().FromBytes("stable.rules", []byte(Rules), "sha256")
	if err != nil {
		t.Fatal(err)
	}
	targets.Signed.Targets["stable.rules"] = file
	targetBytes := signed(t, targets, signer)
	snapshot := metadata.Snapshot(expires)
	snapshot.Signed.Version = version
	snapshot.Signed.Meta["targets.json"] = signedFile(version, targetBytes)
	snapshotBytes := signed(t, snapshot, signer)
	timestamp := metadata.Timestamp(expires)
	timestamp.Signed.Version = version
	timestamp.Signed.Meta["snapshot.json"] = signedFile(version, snapshotBytes)
	return map[string][]byte{
		"metadata/timestamp.json": signed(t, timestamp, signer),
		"metadata/snapshot.json":  snapshotBytes,
		"metadata/targets.json":   targetBytes,
		"targets/stable.rules":    []byte(Rules),
	}
}

func signedFile(version int64, data []byte) *metadata.MetaFiles {
	value := metadata.MetaFile(version)
	sum := sha256.Sum256(data)
	value.Hashes["sha256"] = sum[:]
	value.Length = int64(len(data))
	return value
}

func ZIP(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for name, data := range files {
		entry, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
