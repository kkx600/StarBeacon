package packetanalysis

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"golang.org/x/sys/unix"
)

const MaxTLSKeyBytes = 64 << 10
const MaxTLSCaptureBytes = 16 << 20

var ErrKeyReference = errors.New("案件密钥引用不可用或授权已失效")

type DecryptionRequest struct {
	CaseID    string `json:"case_id"`
	Reference string `json:"key_reference"`
	ArchiveID string `json:"archive_id,omitempty"`
	SampleID  string `json:"sample_id,omitempty"`
}

func (r DecryptionRequest) Validate() error {
	if !contract.ValidID(r.CaseID) || !contract.ValidID(r.Reference) || len(r.Reference) < 16 ||
		(r.ArchiveID == "") == (r.SampleID == "") || r.ArchiveID != "" && !contract.ValidID(r.ArchiveID) || r.SampleID != "" && !contract.ValidID(r.SampleID) {
		return ErrJobInput
	}
	return nil
}

type KeyGrant struct {
	TenantID      string    `json:"tenant_id"`
	ActorID       string    `json:"actor_id"`
	CaseID        string    `json:"case_id"`
	CaptureSHA256 string    `json:"capture_sha256"`
	KeySHA256     string    `json:"key_sha256"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// KeyReferences 只读站点运营方提供的短期授权目录。允许移除清单撤销授权。
type KeyReferences struct{ root *os.Root }

func OpenKeyReferences(directory string) (*KeyReferences, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) == "/" {
		return nil, ErrKeyReference
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, ErrKeyReference
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		root.Close()
		return nil, ErrKeyReference
	}
	return &KeyReferences{root}, nil
}

func (k *KeyReferences) Close() error { return k.root.Close() }

func (k *KeyReferences) read(name string, limit int64) ([]byte, error) {
	f, err := k.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrKeyReference
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() < 1 || info.Size() > limit {
		return nil, ErrKeyReference
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		clear(data)
		return nil, ErrKeyReference
	}
	return data, nil
}

func validHex(raw []byte, sizes ...int) bool {
	for _, size := range sizes {
		if len(raw) == 2*size {
			for _, c := range raw {
				if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
					return false
				}
			}
			return true
		}
	}
	return false
}

func (k *KeyReferences) Authorize(request DecryptionRequest, tenant, actor string, now time.Time) (KeyGrant, error) {
	var grant KeyGrant
	if k == nil || request.Validate() != nil {
		return grant, ErrKeyReference
	}
	data, err := k.read(request.Reference+".json", 4096)
	if err != nil {
		return grant, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&grant) != nil || d.Decode(new(any)) != io.EOF || grant.TenantID != tenant || grant.ActorID != actor || grant.CaseID != request.CaseID ||
		!validHex([]byte(grant.CaptureSHA256), 32) || !validHex([]byte(grant.KeySHA256), 32) ||
		!grant.ExpiresAt.After(now) || grant.ExpiresAt.After(now.Add(24*time.Hour)) {
		return KeyGrant{}, ErrKeyReference
	}
	grant.ExpiresAt = grant.ExpiresAt.UTC()
	return grant, nil
}

func (k *KeyReferences) Load(request DecryptionRequest, grant KeyGrant, now time.Time) ([]byte, error) {
	current, err := k.Authorize(request, grant.TenantID, grant.ActorID, now)
	if err != nil || current != grant {
		return nil, ErrKeyReference
	}
	data, err := k.read(request.Reference+".keylog", MaxTLSKeyBytes)
	if err != nil || digest(data) != grant.KeySHA256 || !keyLogValid(data) {
		clear(data)
		return nil, ErrKeyReference
	}
	return data, nil
}

// 仅接收有界会话秘密，不接收证书私钥或外部配置载入指令。
func keyLogValid(data []byte) bool {
	count := 0
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		fields := bytes.Fields(line)
		if len(fields) != 3 || !validHex(fields[1], 32) {
			return false
		}
		switch string(fields[0]) {
		case "CLIENT_RANDOM":
			if !validHex(fields[2], 48) {
				return false
			}
		case "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "CLIENT_EARLY_TRAFFIC_SECRET", "EXPORTER_SECRET", "EARLY_EXPORTER_SECRET":
			if !validHex(fields[2], 32, 48) {
				return false
			}
		default:
			return false
		}
		count++
	}
	return count > 0
}
