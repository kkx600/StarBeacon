package app

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/kkx600/StarBeacon/internal/config"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/store"
)

func auditArchiveObjects(c config.Config) (*packetarchive.AuditObjects, error) {
	if c.AuditArchiveBucket != "" && c.AuditArchiveDir != "" {
		return nil, errors.New("审计归档只能配置一种存储")
	}
	var objects packetarchive.ObjectStorage
	var err error
	switch {
	case c.AuditArchiveBucket != "":
		objects, err = packetarchive.NewS3Objects(c.ReplayS3Endpoint, c.ReplayS3AccessKey, c.ReplayS3SecretKey, c.AuditArchiveBucket, c.ReplayS3Secure)
	case c.AuditArchiveDir != "":
		if c.Mode != "development" {
			return nil, errors.New("生产审计归档要求支持对象锁定的 S3 存储")
		}
		objects, err = packetarchive.NewLocalObjects(c.AuditArchiveDir)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &packetarchive.AuditObjects{ObjectStorage: objects}, nil
}

func maintainGovernance(ctx context.Context, db *store.Postgres, archive *packetarchive.AuditObjects) error {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		cursor := ""
		for ctx.Err() == nil {
			call, stop := context.WithTimeout(ctx, 10*time.Second)
			tenants, err := db.NotificationTenants(call, cursor)
			if err == nil {
				for _, tenant := range tenants {
					if err = db.ExpireFederated(call, tenant); err != nil {
						break
					}
					if archive != nil {
						if err = db.CleanAuditArchives(call, tenant, archive); err != nil {
							break
						}
					}
				}
			}
			stop()
			if err != nil {
				if ctx.Err() == nil {
					slog.Warn("联邦授权或审计归档清理未完成")
				}
				break
			}
			if len(tenants) < 100 {
				break
			}
			cursor = tenants[len(tenants)-1]
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
	return nil
}
