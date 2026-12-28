// Package upgrade 定义平台与采集器共用的发行包格式和升级过程。
//
// 发行包有两种：全量包带有完整的程序目录，增量包只带有与指定旧版本的差异。两者都包含目标版本的完整文件清单
// 和对清单的签名。升级时先在独立目录中得到完整的目标版本并逐个文件核对，再停止服务、切换和启动，失败时还原。
// Docker 与裸机使用相同的程序目录，只是启动方式不同。
package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	ProductPlatform  = "platform"
	ProductCollector = "collector"

	KindFull   = "full"
	KindUpdate = "update"

	manifestName    = "release.json"
	signatureName   = "release.sig"
	publicKeyName   = "release.pub"
	signatureDomain = "StarBeacon/release.v1\x00"

	// MaxPackageBytes 是单个发行包的上限，与页面上传的上限一致。
	MaxPackageBytes  = 512 << 20
	maxExpandedBytes = 2 << 30
	maxManifestBytes = 8 << 20
	maxFiles         = 20000
)

var (
	ErrPackage   = errors.New("升级包已损坏或格式不受支持")
	ErrUnsigned  = errors.New("升级包没有签名")
	ErrSignature = errors.New("升级包的签名不受信任，请确认来源")

	versionPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*))?$`)
	commitPattern  = regexp.MustCompile(`^[a-f0-9]{40}$`)
	digestPattern  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// File 是目标版本中的一个文件。
type File struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Executable bool   `json:"executable,omitempty"`
}

// Change 是增量包携带的一个文件。From 不为空时内容是相对旧版本该文件的差分。
type Change struct {
	Path string `json:"path"`
	From string `json:"from,omitempty"`
}

// Base 指明增量包适用的旧版本。
type Base struct {
	Version string `json:"version"`
	Tree    string `json:"tree"`
}

type Manifest struct {
	SchemaVersion int       `json:"schema_version"`
	Product       string    `json:"product"`
	Kind          string    `json:"kind"`
	Version       string    `json:"version"`
	Commit        string    `json:"commit"`
	Arch          string    `json:"arch"`
	BuiltAt       time.Time `json:"built_at"`
	// DatabaseSchema 是目标版本的数据库迁移编号，采集器为零。
	DatabaseSchema int      `json:"database_schema,omitempty"`
	Tree           string   `json:"tree"`
	Base           *Base    `json:"base,omitempty"`
	Files          []File   `json:"files"`
	Changes        []Change `json:"changes,omitempty"`
}

// tree 计算文件清单的摘要，用来确认已安装的版本与增量包要求的旧版本完全一致。
func tree(files []File) string {
	sum := sha256.New()
	for _, file := range files {
		fmt.Fprintf(sum, "%s\x00%s\x00%d\x00%t\n", file.Path, file.SHA256, file.Size, file.Executable)
	}
	return hex.EncodeToString(sum.Sum(nil))
}

func validPath(name string) bool {
	return name != "" && len(name) <= 512 && path.Clean(name) == name && !path.IsAbs(name) && name != "." && !strings.HasPrefix(name, "../") && name != ".." &&
		!strings.ContainsAny(name, "\\\x00\r\n") && name != manifestName && name != signatureName
}

func (m Manifest) validate() error {
	if m.SchemaVersion != 1 || m.Product != ProductPlatform && m.Product != ProductCollector || !versionPattern.MatchString(m.Version) || !commitPattern.MatchString(m.Commit) ||
		m.Arch != "amd64" && m.Arch != "arm64" || m.BuiltAt.IsZero() || m.DatabaseSchema < 0 || len(m.Files) == 0 || len(m.Files) > maxFiles {
		return ErrPackage
	}
	var total int64
	known := make(map[string]bool, len(m.Files))
	for i, file := range m.Files {
		// 清单按路径排序且不重复，同一目录只有一种写法和一个摘要。
		if !validPath(file.Path) || !digestPattern.MatchString(file.SHA256) || file.Size < 0 || file.Size > maxDeltaFile || i > 0 && m.Files[i-1].Path >= file.Path {
			return ErrPackage
		}
		if total += file.Size; total > maxExpandedBytes {
			return ErrPackage
		}
		known[file.Path] = true
	}
	if m.Tree != tree(m.Files) {
		return ErrPackage
	}
	if m.Kind == KindFull {
		if m.Base != nil || len(m.Changes) != 0 {
			return ErrPackage
		}
		return nil
	}
	if m.Kind != KindUpdate || m.Base == nil || !versionPattern.MatchString(m.Base.Version) || !digestPattern.MatchString(m.Base.Tree) || Compare(m.Base.Version, m.Version) >= 0 {
		return ErrPackage
	}
	for i, change := range m.Changes {
		if !known[change.Path] || change.From != "" && !validPath(change.From) || i > 0 && m.Changes[i-1].Path >= change.Path {
			return ErrPackage
		}
	}
	return nil
}

// Label 用于目录名和界面，同一版本重新构建时也不会重名。
func (m Manifest) Label() string { return m.Version + "-" + m.Tree[:12] }

func parseManifest(raw []byte) (Manifest, error) {
	var m Manifest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) > maxManifestBytes || decoder.Decode(&m) != nil {
		return Manifest{}, ErrPackage
	}
	return m, m.validate()
}

func sign(raw []byte, key ed25519.PrivateKey) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(signatureDomain), raw...))) + "\n")
}

func verifySignature(raw, signature []byte, key ed25519.PublicKey) error {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(signature)))
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(signatureDomain), raw...), decoded) {
		return ErrSignature
	}
	return nil
}

// KeyID 是公钥的简短标识，便于现场核对两端使用的是否为同一把钥匙。
func KeyID(key ed25519.PublicKey) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// Compare 按语义化版本比较，预发布版本低于同号的正式版本。
func Compare(a, b string) int {
	left, right := versionPattern.FindStringSubmatch(a), versionPattern.FindStringSubmatch(b)
	if left == nil || right == nil {
		return strings.Compare(a, b)
	}
	for i := 1; i <= 3; i++ {
		if order := compareNumbers(left[i], right[i]); order != 0 {
			return order
		}
	}
	switch {
	case left[4] == right[4]:
		return 0
	case left[4] == "":
		return 1
	case right[4] == "":
		return -1
	}
	return slices.CompareFunc(strings.Split(left[4], "."), strings.Split(right[4], "."), func(x, y string) int {
		_, first := strconv.ParseUint(x, 10, 64)
		_, second := strconv.ParseUint(y, 10, 64)
		switch {
		case first == nil && second == nil:
			return compareNumbers(x, y)
		case first == nil:
			return -1
		case second == nil:
			return 1
		}
		return strings.Compare(x, y)
	})
}

func compareNumbers(a, b string) int {
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}
