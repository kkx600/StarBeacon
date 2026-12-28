// Package connect 在随附的依赖服务启动后签发最小权限的访问凭据，并建立存储桶。
package connect

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/kkx600/StarBeacon/internal/deploy"
)

// 平台只读，Worker 维护索引。两者都不能管理集群或其他索引。
var roles = map[string]string{
	"platform-es-api-key": `{"name":"starbeacon-platform","role_descriptors":{"platform":{"cluster":["monitor"],"indices":[{"names":["sb-*"],"privileges":["read","view_index_metadata","monitor"]}]}}}`,
	"worker-es-api-key":   `{"name":"starbeacon-worker","role_descriptors":{"worker":{"cluster":["monitor","manage_index_templates","manage_ilm"],"indices":[{"names":["sb-*"],"privileges":["create_index","read","write","manage","view_index_metadata"]}]}}}`,
}

// Run 等待依赖服务就绪后执行，重复执行只补缺少的部分。
func Run(ctx context.Context, h deploy.Host) error {
	links, err := h.Links()
	if err != nil {
		return err
	}
	return provision(ctx, h, links)
}

type keys interface {
	HasKey(name string) bool
	SaveKey(name, value string) error
}

func provision(ctx context.Context, h keys, links deploy.Links) error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(links.CA)) {
		return errors.New("部署 CA 无效")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	for name, body := range roles {
		if h.HasKey(name) {
			continue
		}
		var key string
		if err := retry(ctx, func() (err error) { key, err = issue(ctx, client, links, body); return err }); err != nil {
			return fmt.Errorf("签发检索凭据：%w", err)
		}
		if err := h.SaveKey(name, key); err != nil {
			return err
		}
	}
	storage, err := minio.New(links.StorageAddress, &minio.Options{Creds: credentials.NewStaticV4(links.StorageUser, links.StoragePassword, ""), Secure: true, Transport: transport, Region: "us-east-1"})
	if err != nil {
		return err
	}
	for i, name := range links.Buckets {
		// 审计归档需要对象锁定，只能在建立时开启。
		if err := retry(ctx, func() error { return bucket(ctx, storage, name, i == 1) }); err != nil {
			return fmt.Errorf("建立存储桶 %s：%w", name, err)
		}
	}
	return nil
}

func issue(ctx context.Context, client *http.Client, links deploy.Links, body string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, links.ElasticURL+"/_security/api_key", bytes.NewBufferString(body))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.SetBasicAuth("elastic", links.ElasticPassword)
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var out struct {
		Encoded string `json:"encoded"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&out); err != nil || response.StatusCode != http.StatusOK || out.Encoded == "" {
		return "", fmt.Errorf("Elasticsearch 返回 %d", response.StatusCode)
	}
	return out.Encoded, nil
}

func bucket(ctx context.Context, storage *minio.Client, name string, locked bool) error {
	found, err := storage.BucketExists(ctx, name)
	if err != nil {
		return err
	}
	if !found {
		if err := storage.MakeBucket(ctx, name, minio.MakeBucketOptions{ObjectLocking: locked}); err != nil {
			return err
		}
	}
	return storage.EnableVersioning(ctx, name)
}

// retry 等待刚启动的服务可以使用，最长由 ctx 限制。
func retry(ctx context.Context, do func() error) error {
	for {
		err := do()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(2 * time.Second):
		}
	}
}
