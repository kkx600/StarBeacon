package upgrade

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"strings"
)

func readKey(name, kind string) ([]byte, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 16<<10))
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != kind || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("发布密钥必须是单个 PEM 文件")
	}
	return block.Bytes, nil
}

// LoadPublicKey 读取核对升级包用的发布公钥。
func LoadPublicKey(name string) (ed25519.PublicKey, error) {
	raw, err := readKey(name, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	value, err := x509.ParsePKIXPublicKey(raw)
	key, ok := value.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("发布公钥必须是 Ed25519")
	}
	return key, nil
}

// LoadPrivateKey 读取签名用的发布私钥，只在构建发行包时使用。
func LoadPrivateKey(name string) (ed25519.PrivateKey, error) {
	raw, err := readKey(name, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	value, err := x509.ParsePKCS8PrivateKey(raw)
	key, ok := value.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("发布私钥必须是 Ed25519")
	}
	return key, nil
}

func encodePublicKey(key ed25519.PublicKey) ([]byte, error) {
	raw, err := x509.MarshalPKIXPublicKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: raw}), err
}

func writeKeys(privateName, publicName string) (ed25519.PublicKey, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, err
	}
	encoded, err := encodePublicKey(public)
	if err != nil {
		return nil, err
	}
	// 已有的密钥不覆盖，丢失原私钥后已安装的主机将无法再升级。
	if err := writeSynced(privateName, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600); err != nil {
		return nil, err
	}
	return public, writeSynced(publicName, encoded, 0644)
}
