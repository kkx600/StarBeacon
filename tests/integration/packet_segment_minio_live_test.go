//go:build integration && minio_live

package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/minio/minio-go/v7"
)

// 实机组使用显式提供的隔离服务。每层新建专属桶，验证后仅清理本次创建的版本。
func TestMinIOPacketArchiveColdMigration(t *testing.T) {
	endpoint, user, password := os.Getenv("SB_EVAL_S3_ENDPOINT"), os.Getenv("MINIO_ROOT_USER"), os.Getenv("MINIO_ROOT_PASSWORD")
	if endpoint == "" || user == "" || password == "" {
		t.Fatal("缺少验收专用 S3 地址或凭据")
	}
	var id [8]byte
	_, err := rand.Read(id[:])
	require(t, err)
	checkPackedPacketArchive(t, "s3", func(ctx context.Context, _ string, tier string) packetarchive.ObjectStorage {
		bucket := "sb-rv5-" + hex.EncodeToString(id[:]) + "-" + tier
		objects, err := packetarchive.NewS3Objects(endpoint, user, password, bucket, true)
		require(t, err)
		require(t, objects.Client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{ObjectLocking: true}))
		t.Cleanup(func() {
			clean, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			for item := range objects.Client.ListObjects(clean, bucket, minio.ListObjectsOptions{Recursive: true, WithVersions: true}) {
				require(t, item.Err)
				require(t, objects.Client.RemoveObject(clean, bucket, item.Key, minio.RemoveObjectOptions{VersionID: item.VersionID}))
			}
			require(t, objects.Client.RemoveBucket(clean, bucket))
		})
		version, err := objects.Client.GetBucketVersioning(ctx, bucket)
		require(t, err)
		lock, _, _, _, err := objects.Client.GetObjectLockConfig(ctx, bucket)
		require(t, err)
		if !version.Enabled() || lock != "Enabled" {
			t.Fatal("验收桶未启用版本控制和对象锁定")
		}
		t.Logf("MinIO %s 层 versioning=%s object_lock=%s", tier, version.Status, lock)
		return objects
	})
}
