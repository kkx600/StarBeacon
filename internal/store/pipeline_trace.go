package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
)

type PipelineTrace struct {
	EventID            string                          `json:"event_id"`
	SensorID           string                          `json:"sensor_id"`
	CanAnnotate        bool                            `json:"can_annotate"`
	Evidence           *packetanalysis.LatencyEvidence `json:"evidence"`
	SourceObserved     time.Time                       `json:"source_observed_at"`
	IngressAt          time.Time                       `json:"ingress_at"`
	SampledAt          time.Time                       `json:"sampled_at"`
	WrittenAt          *time.Time                      `json:"written_at"`
	SearchableAt       *time.Time                      `json:"searchable_at"`
	ProviderAcceptedAt *time.Time                      `json:"provider_accepted_at"`
	FirstFailureAt     *time.Time                      `json:"first_failure_at"`
	Registration       string                          `json:"-"`
	Flow               packetanalysis.CaptureFlow      `json:"-"`
}

const pipelineTraceSQL = `SELECT p.event_id,p.sensor_id,p.registration_id,p.source_flow,p.evidence,p.source_observed_at,p.ingress_at,
 p.sampled_at,p.written_at,p.searchable_at,p.first_failure_at,(
  SELECT min(d.updated_at) FROM notification_batches b JOIN notification_deliveries d ON d.tenant_id=b.tenant_id AND d.batch_id=b.id
  WHERE b.tenant_id=$1 AND d.tenant_id=$1 AND b.upstream_batch_id=p.batch_id AND d.state='accepted'
  AND b.message->'alerts' @> jsonb_build_array(jsonb_build_object('id',p.event_id))
 ) FROM alert_pipeline_samples p WHERE p.tenant_id=$1 AND p.event_id=$2 AND p.expires_at>now()`

func scanPipelineTrace(row pgx.Row) (trace PipelineTrace, err error) {
	var flow, evidence []byte
	if err := row.Scan(&trace.EventID, &trace.SensorID, &trace.Registration, &flow, &evidence, &trace.SourceObserved, &trace.IngressAt,
		&trace.SampledAt, &trace.WrittenAt, &trace.SearchableAt, &trace.FirstFailureAt, &trace.ProviderAcceptedAt); err != nil {
		return trace, err
	}
	if len(flow) != 0 {
		if err := json.Unmarshal(flow, &trace.Flow); err != nil {
			return trace, err
		}
	}
	if len(evidence) != 0 {
		if err := json.Unmarshal(evidence, &trace.Evidence); err != nil {
			return trace, err
		}
	}
	trace.CanAnnotate = trace.Evidence == nil && trace.Flow.Valid()
	return trace, nil
}

func (p *Postgres) PipelineTrace(ctx context.Context, actor model.Principal, event string) (trace PipelineTrace, err error) {
	if !contract.ValidID(event) {
		return trace, ErrPipelineQuery
	}
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, model.ErrUnauthenticated); err != nil {
			return err
		}
		trace, err = scanPipelineTrace(tx.QueryRow(ctx, pipelineTraceSQL, actor.TenantID, event))
		return err
	})
	return trace, err
}

func (p *Postgres) PipelinePacketEvidence(ctx context.Context, actor model.Principal, event string, input packetanalysis.LatencyAnnotation) (trace PipelineTrace, evidence FrozenPacketEvidence, err error) {
	if !contract.ValidID(event) || !input.Valid() {
		return trace, evidence, packetanalysis.ErrLatencyEvidence
	}
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, actor); err != nil {
			return err
		}
		var err error
		trace, err = scanPipelineTrace(tx.QueryRow(ctx, pipelineTraceSQL, actor.TenantID, event))
		if err != nil {
			return err
		}
		if trace.Evidence != nil && trace.Evidence.LatencyAnnotation != input {
			return ErrConflict
		}
		if trace.Evidence != nil {
			return nil
		}
		evidence, err = pipelinePacketArchive(ctx, tx, actor.TenantID, trace, input.ArchiveID)
		return err
	})
	return trace, evidence, err
}

func pipelinePacketArchive(ctx context.Context, tx pgx.Tx, tenant string, trace PipelineTrace, id string) (FrozenPacketEvidence, error) {
	var out FrozenPacketEvidence
	if !trace.CanAnnotate {
		return out, packetanalysis.ErrLatencyEvidence
	}
	source, archive, _, err := packetAnalysisSource(ctx, tx, tenant, id, "")
	if err != nil {
		return out, err
	}
	capture := archive.Manifest.Capture
	if capture.SensorID != trace.SensorID || capture.RegistrationID != trace.Registration ||
		capture.StartedAt.After(trace.SourceObserved) || capture.EndedAt.Before(trace.SourceObserved.Add(-10*time.Minute)) {
		return out, packetanalysis.ErrLatencyEvidence
	}
	if source.RawBytes > packetanalysis.MaxCompareArchiveBytes {
		return out, packetanalysis.ErrJobLimit
	}
	return FrozenPacketEvidence{Evidence: source, Archive: archive}, nil
}

func (p *Postgres) AttachPipelinePacketEvidence(ctx context.Context, actor model.Principal, event string, mark packetanalysis.LatencyEvidence, request string) (trace PipelineTrace, err error) {
	if !contract.ValidID(event) || !mark.LatencyAnnotation.Valid() {
		return trace, packetanalysis.ErrLatencyEvidence
	}
	body, err := json.Marshal(mark)
	if err != nil {
		return trace, err
	}
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := packetAnalysisActor(ctx, tx, actor); err != nil {
			return err
		}
		trace, err = scanPipelineTrace(tx.QueryRow(ctx, pipelineTraceSQL+" FOR UPDATE OF p", actor.TenantID, event))
		if err != nil {
			return err
		}
		if trace.Evidence != nil {
			if trace.Evidence.LatencyAnnotation != mark.LatencyAnnotation {
				return ErrConflict
			}
			return nil
		}
		source, err := pipelinePacketArchive(ctx, tx, actor.TenantID, trace, mark.ArchiveID)
		if err != nil {
			return err
		}
		if source.Evidence.RawSHA256 != mark.ArchiveSHA256 || mark.First.Number != mark.FirstFrame ||
			mark.Ready.Number != mark.ReadyFrame || mark.First.CapturedAt.Before(trace.SourceObserved.Add(-10*time.Minute)) ||
			mark.Ready.CapturedAt.Before(mark.First.CapturedAt) || mark.Ready.CapturedAt.After(trace.SourceObserved) {
			return packetanalysis.ErrLatencyEvidence
		}
		if _, err := tx.Exec(ctx, `UPDATE alert_pipeline_samples SET evidence=$3 WHERE tenant_id=$1 AND event_id=$2`, actor.TenantID, event, body); err != nil {
			return err
		}
		trace.Evidence, trace.CanAnnotate = &mark, false
		return insertOperationAudit(ctx, tx, actor, "pipeline.evidence.annotate", event+"/"+mark.ArchiveID, request)
	})
	return trace, err
}
