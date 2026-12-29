package packetarchive

import (
	"context"
	"io"
	"time"

	"github.com/minio/minio-go/v7"
)

type AuditObjects struct{ ObjectStorage }

func AuditObjectKey(tenant, id, digest string) string {
	return "audit/" + tenant + "/" + id + "/" + digest
}

func (s *AuditObjects) PutArchive(ctx context.Context, key string, body io.Reader, size int64, digest string, until time.Time) (string, error) {
	if until.IsZero() {
		return "", ErrIntegrity
	}
	if storage, ok := s.ObjectStorage.(*S3Objects); ok {
		// 保留期按秒传给存储服务，小数部分会被舍去，因此向上取整，不能早于要求的时间。
		return storage.put(ctx, key, body, size, digest, until.UTC().Add(time.Second-time.Nanosecond).Truncate(time.Second))
	}
	return s.Put(ctx, key, body, size, digest)
}

func (s *S3Objects) verifyAuditLock(ctx context.Context, key, version string, until time.Time) error {
	if until.IsZero() {
		return nil
	}
	mode, expires, err := s.Client.GetObjectRetention(ctx, s.Bucket, key, version)
	if err != nil {
		return err
	}
	if mode == nil || *mode != minio.Compliance || expires == nil || expires.Before(until) {
		return ErrIntegrity
	}
	return nil
}

func (s *AuditObjects) SetArchiveHold(ctx context.Context, key, version string, held bool) error {
	if !validObjectKey(key) || !ValidObjectVersion(version) {
		return ErrIntegrity
	}
	if storage, ok := s.ObjectStorage.(*S3Objects); ok {
		state := minio.LegalHoldDisabled
		if held {
			state = minio.LegalHoldEnabled
		}
		err := storage.Client.PutObjectLegalHold(ctx, storage.Bucket, key, minio.PutObjectLegalHoldOptions{VersionID: version, Status: &state})
		if err != nil {
			return err
		}
		observed, err := storage.Client.GetObjectLegalHold(ctx, storage.Bucket, key, minio.GetObjectLegalHoldOptions{VersionID: version})
		if err != nil {
			return err
		}
		if observed == nil || *observed != state {
			return ErrIntegrity
		}
	}
	return nil
}
