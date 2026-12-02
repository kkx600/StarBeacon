package store

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
)

func (p *Postgres) MirrorEvidence(ctx context.Context, user model.Principal, first, second, request string) (result [2]FrozenPacketEvidence, err error) {
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, user); err != nil {
			return err
		}
		for i, id := range []string{first, second} {
			source, archive, _, err := packetAnalysisSource(ctx, tx, user.TenantID, id, "")
			if err != nil {
				return err
			}
			if source.RawBytes > packetanalysis.MaxCompareArchiveBytes {
				return packetanalysis.ErrJobLimit
			}
			result[i] = FrozenPacketEvidence{Evidence: source, Archive: archive}
		}
		if result[0].Archive.Manifest.Capture.SensorID == result[1].Archive.Manifest.Capture.SensorID {
			return packetanalysis.ErrJobInput
		}
		return insertOperationAudit(ctx, tx, user, "pcap.mirror.compare", first+"/"+second, request)
	})
	return result, err
}
