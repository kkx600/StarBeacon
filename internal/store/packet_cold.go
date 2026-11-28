package store

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

type PacketObject struct {
	Key      string
	Version  string
	Encoding packetarchive.Encoding
	Cold     bool
}

func (object PacketObject) Source(warm, cold packetarchive.ObjectStorage) packetarchive.RangeSource {
	objects := warm
	if object.Cold {
		objects = cold
	}
	return func(ctx context.Context, start, length int64) (io.ReadCloser, error) {
		if objects == nil {
			return nil, packetarchive.ErrIntegrity
		}
		return objects.Range(ctx, object.Key, object.Version, start, length)
	}
}

func (row PacketArchive) coldObject() PacketObject {
	m := row.Manifest
	m.Encoding = *row.ColdEncoding
	return PacketObject{Key: packetarchive.ObjectKey(m), Version: row.ColdVersion, Encoding: m.Encoding, Cold: true}
}

// ReadObject 选择当前制品，上传确认和索引的原目录身份继续使用采集器提交的清单。
func (row PacketArchive) ReadObject() PacketObject {
	if row.ColdVersion != "" && row.ColdEncoding != nil {
		return row.coldObject()
	}
	return PacketObject{Key: row.ObjectKey, Version: row.ObjectVersion, Encoding: row.Manifest.Encoding}
}

type PacketColdUsage struct {
	Archives    string `json:"archives"`
	StoredBytes string `json:"stored_bytes"`
}

func (p *Postgres) PacketColdUsage(ctx context.Context, tenant string) (PacketColdUsage, error) {
	var archives, bytes int64
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*),COALESCE(sum((cold_encoding->>'stored_bytes')::bigint),0)
		  FROM packet_archives WHERE tenant_id=$1 AND cold_version<>''`, tenant).Scan(&archives, &bytes)
	})
	return PacketColdUsage{Archives: strconv.FormatInt(archives, 10), StoredBytes: strconv.FormatInt(bytes, 10)}, err
}

const PacketColdTimeout = 20 * time.Minute

func (p *Postgres) claimPacketCold(ctx context.Context, tenant string) (row PacketArchive, err error) {
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var e error
		row, e = scanPacketArchive(tx.QueryRow(ctx, `SELECT `+packetArchiveColumns+` FROM packet_archives
		 WHERE tenant_id=$1 AND state='ready' AND NOT warm_removed AND expires_at>clock_timestamp()
		 AND lease_until<=clock_timestamp() AND (cold_version<>'' OR created_at<=clock_timestamp()-interval '30 days')
		 ORDER BY (cold_version<>'') DESC,created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`, tenant))
		if e != nil {
			return e
		}
		row.LeaseToken = RandomID("packet_cold_")
		_, e = tx.Exec(ctx, `UPDATE packet_archives SET lease_token=$3,lease_until=clock_timestamp()+make_interval(secs=>$4)
		 WHERE tenant_id=$1 AND id=$2`, tenant, row.ID, row.LeaseToken, (PacketColdTimeout + time.Minute).Seconds())
		return e
	})
	return row, err
}

func (p *Postgres) releasePacketCold(ctx context.Context, tenant string, row PacketArchive) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		// 失败的归档短暂让出队列，其他到期归档仍可前进。
		_, err := tx.Exec(ctx, `UPDATE packet_archives SET lease_until=clock_timestamp()+
		 CASE WHEN warm_removed OR expires_at<=clock_timestamp() THEN interval '0' ELSE interval '1 minute' END
		 WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='ready'`, tenant, row.ID, row.LeaseToken)
		return err
	})
}

// MigratePacketArchive 每轮领取一段。持久租约和版本条件保护跨平台实例的重试。
func (p *Postgres) MigratePacketArchive(ctx context.Context, warm, cold packetarchive.ObjectStorage, staging string) (bool, error) {
	if warm == nil || cold == nil || staging == "" {
		return false, packetarchive.ErrIntegrity
	}
	if !p.packetColdMu.TryLock() {
		return false, ErrPacketBusy
	}
	defer p.packetColdMu.Unlock()
	tenants, err := p.packetTenants(ctx)
	if err != nil {
		return false, err
	}
	start := sort.Search(len(tenants), func(i int) bool { return tenants[i] > p.packetColdAfter })
	for _, tenant := range slices.Concat(tenants[start:], tenants[:start]) {
		row, err := p.claimPacketCold(ctx, tenant)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, err
		}
		p.packetColdAfter = tenant
		err = p.migratePacketCold(ctx, tenant, row, warm, cold, staging)
		release, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		err = errors.Join(err, p.releasePacketCold(release, tenant, row))
		cancel()
		return true, err
	}
	return false, nil
}

func (p *Postgres) migratePacketCold(ctx context.Context, tenant string, row PacketArchive, warm, cold packetarchive.ObjectStorage, staging string) error {
	ctx, cancel := context.WithTimeout(ctx, PacketColdTimeout)
	defer cancel()
	if row.ColdVersion == "" {
		var err error
		row, err = p.preparePacketCold(ctx, tenant, row, warm, cold, staging)
		if err != nil {
			return err
		}
	} else {
		copy := row.coldObject()
		if err := packetarchive.VerifyObjectVersion(ctx, cold, copy.Key, copy.Version, copy.Encoding); err != nil {
			return err
		}
	}
	// 冷对象已持久切换。温对象回收失败时，下一轮核对同一冷版本并重试。
	if err := warm.Remove(ctx, row.ObjectKey, row.ObjectVersion); err != nil {
		return err
	}
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE packet_archives SET warm_removed=true
		 WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND cold_version=$4 AND state='ready'`,
			tenant, row.ID, row.LeaseToken, row.ColdVersion)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return insertOperationAudit(ctx, tx, model.Principal{TenantID: tenant, ID: "system"}, "pcap.cold.warm_reclaimed", row.ID, row.LeaseToken)
	})
}

func (p *Postgres) preparePacketCold(ctx context.Context, tenant string, row PacketArchive, warm, cold packetarchive.ObjectStorage, staging string) (PacketArchive, error) {
	if row.ColdEncoding != nil {
		copy := row.coldObject()
		version, exists, err := cold.Locate(ctx, copy.Key, copy.Encoding.StoredBytes, copy.Encoding.StoredSHA256)
		if err != nil {
			return row, err
		}
		if exists {
			if err := packetarchive.VerifyObjectVersion(ctx, cold, copy.Key, version, copy.Encoding); err != nil {
				return row, err
			}
			return p.activatePacketCold(ctx, tenant, row, version)
		}
	}
	release, err := packetarchive.ReserveStaging(staging, 2*(row.Manifest.Encoding.RawBytes+(2<<20)))
	if err != nil {
		return row, err
	}
	defer release()
	file, err := os.CreateTemp(staging, ".packet-cold-")
	if err != nil {
		return row, err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	encoding, err := packetarchive.RecompressCold(ctx, file, row.ReadObject().Source(warm, cold), row.Manifest.Encoding)
	if err != nil {
		return row, err
	}
	raw, err := json.Marshal(encoding)
	if err != nil {
		return row, err
	}
	if err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		tag, e := tx.Exec(ctx, `UPDATE packet_archives SET cold_encoding=$4
		  WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='ready' AND cold_version=''
		  AND expires_at>clock_timestamp() AND lease_until>clock_timestamp() AND (cold_encoding IS NULL OR cold_encoding=$4)`,
			tenant, row.ID, row.LeaseToken, raw)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	}); err != nil {
		return row, err
	}
	row.ColdEncoding = &encoding
	copy := row.coldObject()
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return row, err
	}
	version, err := cold.Put(ctx, copy.Key, file, encoding.StoredBytes, encoding.StoredSHA256)
	if err != nil {
		return row, err
	}
	if err := packetarchive.VerifyObjectVersion(ctx, cold, copy.Key, version, encoding); err != nil {
		return row, err
	}
	return p.activatePacketCold(ctx, tenant, row, version)
}

func (p *Postgres) activatePacketCold(ctx context.Context, tenant string, row PacketArchive, version string) (PacketArchive, error) {
	if !packetarchive.ValidObjectVersion(version) {
		return row, packetarchive.ErrIntegrity
	}
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE packet_archives SET cold_version=$4,cold_migrated_at=clock_timestamp()
		 WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='ready' AND cold_encoding IS NOT NULL
		 AND cold_version='' AND expires_at>clock_timestamp() AND lease_until>clock_timestamp()`, tenant, row.ID, row.LeaseToken, version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return insertOperationAudit(ctx, tx, model.Principal{TenantID: tenant, ID: "system"}, "pcap.cold.migrate", row.ID, row.LeaseToken)
	})
	if err == nil {
		row.ColdVersion = version
	}
	return row, err
}

func (row PacketArchive) removeCold(ctx context.Context, cold packetarchive.ObjectStorage) error {
	if row.ColdEncoding == nil {
		return nil
	}
	if cold == nil {
		return packetarchive.ErrIntegrity
	}
	copy := row.coldObject()
	if copy.Version == "" {
		version, exists, err := cold.Locate(ctx, copy.Key, copy.Encoding.StoredBytes, copy.Encoding.StoredSHA256)
		if err != nil || !exists {
			return err
		}
		copy.Version = version
	}
	return cold.Remove(ctx, copy.Key, copy.Version)
}
