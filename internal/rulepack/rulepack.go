// Package rulepack 封装平台内置规则。文件经发布私钥签名，正文加密，只有同一发布者构建的平台程序能够读取。
//
// 加密用于避免规则原文随安装包和数据库外泄。检测引擎必须读取明文，因此采集器主机的管理员仍能看到生效的规则。
package rulepack

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/buildinfo"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/klauspost/compress/zstd"
)

const (
	magic    = "starbeacon-rules-1"
	MaxBytes = 32 << 20
)

var (
	ErrFormat  = errors.New("不是有效的内置规则文件")
	ErrSource  = errors.New("内置规则文件的签名与本机的发布公钥不符")
	ErrKey     = errors.New("内置规则文件不是为当前版本的平台签发的，请使用同一发布者提供的文件")
	versionRow = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)
)

// Header 是可以公开的说明，不含任何规则内容。
type Header struct {
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	ReleasedAt time.Time `json:"released_at"`
	Rules      int       `json:"rules"`
	Bytes      int64     `json:"bytes"`
	SHA256     string    `json:"sha256"`
	// Notice 是规则来源与许可说明，随平台一起提供。
	Notice string `json:"notice"`
	Sealed string `json:"sealed_sha256"`
}

func (h Header) valid() bool {
	return h.Name != "" && utf8.RuneCountInString(h.Name) <= 128 && versionRow.MatchString(h.Version) && !h.ReleasedAt.IsZero() && h.Rules > 0 &&
		h.Bytes > 0 && h.Bytes <= control.MaxRuleText && len(h.SHA256) == 64 && len(h.Sealed) == 64 && len(h.Notice) <= 16<<10
}

// ContentKey 由发布私钥派生正文密钥，构建时写入平台程序。
func ContentKey(private ed25519.PrivateKey) string {
	key, err := hkdf.Key(sha256.New, private.Seed(), nil, "starbeacon builtin rules", 32)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(key)
}

// 没有发布密钥的开发构建使用固定密钥，只用于联调，不能保护内容。
func cipherFor(contentKey string) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte(magic + "\n" + contentKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func signed(header []byte) []byte { return append([]byte(magic+"\n"), header...) }

// Build 生成内置规则文件。
func Build(header Header, text string, private ed25519.PrivateKey) ([]byte, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("缺少发布私钥")
	}
	header.Rules, header.Bytes, header.SHA256 = control.RuleCount(text), int64(len(text)), control.Digest([]byte(text))
	header.ReleasedAt = header.ReleasedAt.UTC().Truncate(time.Second)
	body, err := Compress(text)
	if err != nil {
		return nil, err
	}
	aead, err := cipherFor(ContentKey(private))
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nonce, nonce, body, []byte(header.SHA256))
	header.Sealed = control.Digest(sealed)
	if !header.valid() || len(sealed) > MaxBytes {
		return nil, errors.New("内置规则的名称、版本、数量或体积无效")
	}
	raw, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(private, signed(raw)))
	return bytes.Join([][]byte{[]byte(magic), []byte(signature), raw, sealed}, []byte("\n")), nil
}

// Read 核对签名后返回说明，不解密正文。
func Read(data []byte, public ed25519.PublicKey) (Header, []byte, error) {
	var header Header
	if len(data) > MaxBytes+64<<10 {
		return header, nil, ErrFormat
	}
	parts := bytes.SplitN(data, []byte("\n"), 4)
	if len(parts) != 4 || string(parts[0]) != magic {
		return header, nil, ErrFormat
	}
	signature, err := base64.StdEncoding.DecodeString(string(parts[1]))
	if err != nil || len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, signed(parts[2]), signature) {
		return header, nil, ErrSource
	}
	if json.Unmarshal(parts[2], &header) != nil || !header.valid() || control.Digest(parts[3]) != header.Sealed {
		return header, nil, ErrFormat
	}
	return header, parts[3], nil
}

// Open 核对签名并取出规则原文。
func Open(data []byte, public ed25519.PublicKey) (Header, string, error) {
	return open(data, public, buildinfo.RulesKey)
}

func open(data []byte, public ed25519.PublicKey, contentKey string) (Header, string, error) {
	header, sealed, err := Read(data, public)
	if err != nil {
		return header, "", err
	}
	aead, err := cipherFor(contentKey)
	if err != nil {
		return header, "", err
	}
	if len(sealed) < aead.NonceSize() {
		return header, "", ErrFormat
	}
	body, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(header.SHA256))
	if err != nil {
		return header, "", ErrKey
	}
	text, err := Expand(body)
	if err != nil || int64(len(text)) != header.Bytes || control.Digest([]byte(text)) != header.SHA256 || control.RuleCount(text) != header.Rules {
		return header, "", ErrFormat
	}
	return header, text, nil
}

// Compress 压缩规则原文。加密后的内容无法再压缩，所以先压缩。
func Compress(text string) ([]byte, error) {
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBetterCompression), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer encoder.Close()
	return encoder.EncodeAll([]byte(text), nil), nil
}

// Expand 还原 Compress 的结果，超出规则包上限时拒绝。
func Expand(data []byte) (string, error) {
	decoder, err := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(64<<20))
	if err != nil {
		return "", err
	}
	defer decoder.Close()
	var out strings.Builder
	if _, err := io.Copy(&out, io.LimitReader(decoder, control.MaxRuleText+1)); err != nil {
		return "", err
	}
	if out.Len() > control.MaxRuleText {
		return "", ErrFormat
	}
	return out.String(), nil
}
