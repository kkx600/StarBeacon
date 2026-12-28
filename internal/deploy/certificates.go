package deploy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"slices"
	"time"
)

const (
	authorityName     = "deploy-ca"
	authorityLifetime = 10 * 365 * 24 * time.Hour
	serverLifetime    = 397 * 24 * time.Hour
	// renewBefore 是提前更换的时间，检查任务每周运行一次，留有多次重试的余地。
	renewBefore = 60 * 24 * time.Hour
)

// authority 是本机部署使用的签发机构，只用来签发服务端证书。探针证书由独立的 CA 签发。
type authority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	encoded     string
	now         time.Time
}

func (h Host) authority(now time.Time) (authority, error) {
	certificateName, keyName := configDirectory+"/tls/"+authorityName+".crt", configDirectory+"/credentials/"+authorityName+".key"
	if !h.exists(keyName) && !h.exists(certificateName) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return authority{}, err
		}
		template := &x509.Certificate{Subject: pkix.Name{CommonName: "StarBeacon 部署 CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(authorityLifetime),
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		certificate, private, err := sign(template, template, key, key)
		if err != nil {
			return authority{}, err
		}
		if err := errors.Join(h.write(keyName, private, 0600, owner{}), h.write(certificateName, certificate, 0644, owner{})); err != nil {
			return authority{}, err
		}
	}
	encoded, err := h.read(certificateName)
	if err != nil {
		return authority{}, err
	}
	private, err := h.read(keyName)
	if err != nil {
		return authority{}, err
	}
	certificate, err := parseCertificate(encoded)
	if err != nil {
		return authority{}, err
	}
	block, _ := pem.Decode([]byte(private))
	if block == nil {
		return authority{}, errors.New("部署 CA 的私钥无效")
	}
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := value.(*ecdsa.PrivateKey)
	if err != nil || !ok || !key.PublicKey.Equal(certificate.PublicKey) {
		return authority{}, errors.New("部署 CA 的证书与私钥不匹配")
	}
	return authority{certificate, key, encoded, now}, nil
}

func sign(template, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) (certificate, private string, err error) {
	if template.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127)); err != nil {
		return "", "", err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		return "", "", err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})), nil
}

func parseCertificate(content string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(content))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("证书文件无效")
	}
	return x509.ParseCertificate(block.Bytes)
}

// server 描述一张服务端证书。
type server struct {
	name             string
	certificate, key string
	names            []string
	owner            owner
	// readable 为真时证书对其他账号可读，依赖服务的材料只给各自的账号。
	readable bool
}

// ensure 保证证书可用，返回是否换了新的。由现场换上的证书不属于部署 CA，保持不动。
func (h Host) ensure(ca authority, s server) (bool, error) {
	if h.exists(s.certificate) && h.exists(s.key) {
		content, err := h.read(s.certificate)
		if err != nil {
			return false, err
		}
		current, err := parseCertificate(content)
		if err != nil {
			return false, err
		}
		if !bytes.Equal(current.RawIssuer, ca.certificate.RawSubject) || current.CheckSignatureFrom(ca.certificate) != nil {
			return false, nil
		}
		if current.NotAfter.Sub(ca.now) > renewBefore && slices.Equal(subjects(current), s.names) {
			return false, h.own(h.path(s.key), s.owner.uid, s.owner.gid)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, err
	}
	template := &x509.Certificate{Subject: pkix.Name{CommonName: s.name}, NotBefore: ca.now.Add(-time.Hour), NotAfter: ca.now.Add(serverLifetime), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	for _, name := range s.names {
		if address := net.ParseIP(name); address != nil {
			template.IPAddresses = append(template.IPAddresses, address)
		} else {
			template.DNSNames = append(template.DNSNames, name)
		}
	}
	certificate, private, err := sign(template, ca.certificate, key, ca.key)
	if err != nil {
		return false, err
	}
	mode := os.FileMode(0400)
	if s.readable {
		mode = 0644
	}
	return true, errors.Join(h.write(s.key, private, 0400, s.owner), h.write(s.certificate, certificate, mode, s.owner))
}

// subjects 按签发时的写法列出证书中的地址，用来判断地址是否变化。
func subjects(certificate *x509.Certificate) []string {
	var names []string
	names = append(names, certificate.DNSNames...)
	for _, address := range certificate.IPAddresses {
		names = append(names, address.String())
	}
	return names
}

// sanList 去重并把域名排在 IP 之前，与证书中的顺序一致。
func sanList(names ...string) []string {
	var hosts, addresses []string
	for _, name := range names {
		if address := net.ParseIP(name); address != nil {
			if text := address.String(); !slices.Contains(addresses, text) {
				addresses = append(addresses, text)
			}
		} else if !slices.Contains(hosts, name) {
			hosts = append(hosts, name)
		}
	}
	return append(hosts, addresses...)
}
