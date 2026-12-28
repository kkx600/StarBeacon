package store

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/replay"
)

type FrozenPacketEvidence struct {
	Evidence packetanalysis.Source
	Archive  PacketArchive
	Sample   replay.Sample
	// TLSKeyVersion 随会话密钥的导入和删除变化，没有可用密钥时为空。
	TLSKeyVersion string
	TLSKeys       int
}

func (p *Postgres) AuthorizePacketDecryption(ctx context.Context, u model.Principal, in packetanalysis.DecryptionRequest, grant packetanalysis.KeyGrant, request string, completed bool) (out FrozenPacketEvidence, err error) {
	if in.Validate() != nil || grant.ActorID != u.ID || grant.TenantID != u.TenantID || grant.CaseID != in.CaseID {
		return out, packetanalysis.ErrKeyReference
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, u); err != nil {
			return err
		}
		record, err := scanIncident(tx.QueryRow(ctx, `SELECT `+incidentColumns+` FROM incidents
		 WHERE tenant_id=$1 AND id=$2 AND state IN('open','investigating') AND clock_timestamp()<$3 FOR SHARE`, u.TenantID, in.CaseID, grant.ExpiresAt))
		if err != nil {
			return err
		}
		if record.Spec.OwnerID != u.ID {
			return pgx.ErrNoRows
		}
		out.Evidence, out.Archive, out.Sample, err = packetAnalysisSource(ctx, tx, u.TenantID, in.ArchiveID, in.SampleID)
		if err != nil {
			return err
		}
		if out.Evidence.RawSHA256 != grant.CaptureSHA256 {
			return pgx.ErrNoRows
		}
		if out.Evidence.RawBytes > packetanalysis.MaxTLSCaptureBytes {
			return packetanalysis.ErrJobLimit
		}
		operation := "pcap.decryption.authorize"
		if completed {
			operation = "pcap.decryption.verified"
		}
		return insertOperationAudit(ctx, tx, u, operation, in.CaseID+"/"+out.Evidence.ID, request)
	})
	return out, err
}
