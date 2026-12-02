package rulesource

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

func ValidateRoot(data []byte) error {
	if len(data) == 0 || len(data) > MaxRootBytes {
		return ErrTrust
	}
	trusted, err := trustedmetadata.New(data)
	if err != nil || !validVersion(trusted.Root.Signed.Version) {
		return ErrTrust
	}
	return nil
}

func validVersion(version int64) bool {
	return version > 0 && version <= (1<<53)-1
}

// Verify 由 go-tuf 维护可信元数据。只有通过签名、版本、期限和制品校验的内容能成为候选。
func Verify(ctx context.Context, channel Channel, root []byte, prior config.MetadataStore, policy outbound.Policy, archive []byte) (Proof, string, error) {
	channel, err := channel.Validate(policy)
	if err != nil || prior == nil || ((channel.Mode == "offline") != (len(archive) > 0)) {
		return Proof{}, "", ErrInput
	}
	if err := ValidateRoot(root); err != nil {
		return Proof{}, "", err
	}
	if channel.Mode == "offline" {
		channel.MetadataURL, channel.TargetsURL = "https://rules.invalid/metadata", "https://rules.invalid/targets"
	}
	metadataURL, _ := url.Parse(channel.MetadataURL)
	targetsURL, _ := url.Parse(channel.TargetsURL)
	client := &sourceFetcher{metadata: metadataURL, targets: targetsURL, remaining: MaxArchiveBytes}
	if channel.Mode == "online" {
		client.http = policy.HTTPClient()
		defer client.http.CloseIdleConnections()
	} else if client.files, err = offlineFiles(archive); err != nil {
		return Proof{}, "", err
	}
	options, err := config.New(channel.MetadataURL, root)
	if err != nil {
		return Proof{}, "", ErrInput
	}
	options.RemoteTargetsURL = channel.TargetsURL
	options.MetadataStore, options.Fetcher = prior, client
	options.MaxRootRotations, options.MaxDelegations = 16, 24
	options.RootMaxLength, options.TimestampMaxLength = MaxRootBytes, 32<<10
	options.SnapshotMaxLength, options.TargetsMaxLength = MaxMetadataBytes, MaxMetadataBytes
	// 文件只由验证器生成并放在私有临时目录，可信状态单独存储。
	scratch, err := os.MkdirTemp("", ".starbeacon-rule-source-")
	if err != nil {
		return Proof{}, "", ErrTransport
	}
	defer os.RemoveAll(scratch)
	clientVerifier, err := updater.NewContext(ctx, options)
	if err != nil {
		return Proof{}, "", explain(err)
	}
	if err := clientVerifier.RefreshContext(ctx); err != nil {
		return Proof{}, "", explain(err)
	}
	target, err := clientVerifier.GetTargetInfoContext(ctx, channel.Target)
	if err != nil {
		return Proof{}, "", explain(err)
	}
	if target.Length < 1 || target.Length > MaxTargetBytes ||
		(len(target.Hashes["sha256"]) != sha256.Size && len(target.Hashes["sha512"]) != 64) {
		return Proof{}, "", ErrPayload
	}
	_, data, err := clientVerifier.DownloadTargetContext(ctx, target, filepath.Join(scratch, "rules"), "")
	if err != nil {
		return Proof{}, "", explain(err)
	}
	trusted := clientVerifier.GetTrustedMetadataSet()
	top := trusted.Targets[metadata.TARGETS].Signed
	proof := Proof{
		RootVersion: trusted.Root.Signed.Version, TimestampVersion: trusted.Timestamp.Signed.Version,
		SnapshotVersion: trusted.Snapshot.Signed.Version, TargetsVersion: top.Version,
		ExpiresAt: minTime(trusted.Root.Signed.Expires, trusted.Timestamp.Signed.Expires, trusted.Snapshot.Signed.Expires),
	}
	for _, role := range trusted.Targets {
		proof.ExpiresAt = minTime(proof.ExpiresAt, role.Signed.Expires)
	}
	if !validVersion(proof.RootVersion) || !validVersion(proof.TimestampVersion) ||
		!validVersion(proof.SnapshotVersion) || !validVersion(proof.TargetsVersion) || !proof.ExpiresAt.After(time.Now()) {
		return Proof{}, "", ErrTrust
	}
	sum := sha256.Sum256(data)
	proof.SHA256 = hex.EncodeToString(sum[:])
	rules, err := Rules(channel.Target, data)
	return proof, rules, err
}

func minTime(first time.Time, rest ...time.Time) time.Time {
	for _, value := range rest {
		if value.Before(first) {
			first = value
		}
	}
	return first
}

func explain(err error) error {
	var failed *metadata.ErrDownloadHTTP
	if errors.As(err, &failed) || errors.Is(err, ErrTransport) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ErrTransport
	}
	return ErrTrust
}

type sourceFetcher struct {
	metadata, targets *url.URL
	http              *http.Client
	files             map[string]*zip.File
	remaining         int64
}

func (f *sourceFetcher) DownloadFile(address string, maxBytes int64, _ time.Duration) ([]byte, error) {
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	return f.DownloadFileContext(ctx, address, maxBytes)
}

func (f *sourceFetcher) DownloadFileContext(ctx context.Context, address string, maxBytes int64) ([]byte, error) {
	u, err := url.Parse(address)
	if err != nil || u.User != nil || u.Fragment != "" || u.ForceQuery || u.RawQuery != "" ||
		path.Clean(u.Path) != u.Path || strings.ContainsAny(u.Path, "\\\x00\r\n") || maxBytes < 1 {
		return nil, ErrTransport
	}
	dir, relative := directoryEntry(u, f.metadata, f.targets)
	if dir == "" || !validPath(relative) {
		return nil, ErrTransport
	}
	limit := min(maxBytes, f.remaining)
	if limit < 1 {
		return nil, ErrTransport
	}
	var body io.ReadCloser
	if f.http != nil {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, ErrTransport
		}
		response, err := f.http.Do(request)
		if err != nil {
			return nil, ErrTransport
		}
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			return nil, &metadata.ErrDownloadHTTP{StatusCode: response.StatusCode}
		}
		if response.ContentLength > limit {
			response.Body.Close()
			return nil, ErrTransport
		}
		body = response.Body
	} else {
		entry := f.files[dir+"/"+relative]
		if entry == nil {
			return nil, &metadata.ErrDownloadHTTP{StatusCode: http.StatusNotFound}
		}
		if entry.UncompressedSize64 > uint64(limit) || ctx.Err() != nil {
			return nil, ErrTransport
		}
		body, err = entry.Open()
		if err != nil {
			return nil, ErrPayload
		}
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || int64(len(data)) > limit || ctx.Err() != nil {
		return nil, ErrTransport
	}
	f.remaining -= int64(len(data))
	return data, nil
}

func directoryEntry(u, metadataURL, targetsURL *url.URL) (string, string) {
	for _, v := range []struct {
		key  string
		base *url.URL
	}{{"metadata", metadataURL}, {"targets", targetsURL}} {
		if u.Scheme == v.base.Scheme && u.Host == v.base.Host {
			if name, ok := strings.CutPrefix(u.Path, v.base.Path+"/"); ok && name != "" {
				return v.key, name
			}
		}
	}
	return "", ""
}

func offlineFiles(data []byte) (map[string]*zip.File, error) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(data) > MaxArchiveBytes || len(archive.File) == 0 || len(archive.File) > 256 {
		return nil, ErrPayload
	}
	files := make(map[string]*zip.File, len(archive.File))
	var total uint64
	for _, entry := range archive.File {
		if !validPath(entry.Name) || !entry.Mode().IsRegular() || files[entry.Name] != nil ||
			(!strings.HasPrefix(entry.Name, "metadata/") && !strings.HasPrefix(entry.Name, "targets/")) ||
			entry.UncompressedSize64 > MaxTargetBytes {
			return nil, ErrPayload
		}
		total += entry.UncompressedSize64
		if total > MaxArchiveBytes {
			return nil, ErrPayload
		}
		files[entry.Name] = entry
	}
	return files, nil
}
