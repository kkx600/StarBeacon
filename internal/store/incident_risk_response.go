package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
)

type riskTask struct {
	id, kind, state, hash       string
	command, signature, receipt []byte
	updated, created            time.Time
	delivered                   *time.Time
}

type riskResponse struct {
	value  int
	assets []string
	ref    string
}

func (t riskTask) read(f *riskFact, end time.Time, filtered bool, gateway string, key ed25519.PublicKey) (riskResponse, bool) {
	var cmd control.Command
	if t.id == "" || !t.created.Before(end) || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, control.SignedBytes(t.command), t.signature) || control.Digest(t.command) != t.hash ||
		json.Unmarshal(t.command, &cmd) != nil || cmd.ID != t.id || cmd.Kind != t.kind || cmd.TenantID != f.doc.TenantID || control.Validate(cmd) != nil {
		return riskResponse{}, false
	}
	out := riskResponse{value: -1, ref: f.ref() + "/response/" + t.hash}
	var result control.Receipt
	terminal := t.updated.Before(end) && json.Unmarshal(t.receipt, &result) == nil && result.CommandID == cmd.ID && result.CommandSHA256 == t.hash &&
		result.State == t.state && result.FinishedAt != nil && result.FinishedAt.Before(end) && !result.FinishedAt.Before(cmd.IssuedAt)
	var effective, ongoing bool
	released := false
	if gateway != "" {
		action, err := gatewayblock.ReadAction(cmd.Payload, cmd.IssuedAt, cmd.ExpiresAt)
		observed, e := gatewayObservation(f.doc)
		if err != nil || e != nil || action.RequestID != gateway || action.EventID != f.doc.EventID || action.Flow != observed.Flow {
			return out, false
		}
		for id := range f.association.assets {
			out.assets = append(out.assets, id)
		}
		if terminal && result.State == "succeeded" {
			r, err := gatewayblock.ReadResult(result.Result, action, cmd.IssuedAt, cmd.ExpiresAt, *result.FinishedAt)
			if err != nil {
				return out, true
			}
			ongoing = r.Observation != nil && r.Observation.State == gatewayblock.FlowContinued
			effective = end.Before(r.LeaseUntil)
		}
	} else {
		a, err := responseapi.ReadAction(cmd.Payload)
		if err != nil || !a.Matches(cmd.Kind) {
			return out, false
		}
		if a.Host != nil {
			if _, ok := f.association.assets[a.Host.AssetID]; ok {
				out.assets = append(out.assets, a.Host.AssetID)
			}
		} else if f.association.addresses[a.TargetIP] {
			for id := range f.association.owners[a.TargetIP] {
				out.assets = append(out.assets, id)
			}
		}
		if filtered && len(out.assets) == 0 {
			return out, false
		}
		if terminal && result.State == "succeeded" {
			r, err := responseapi.ReadResult(result.Result, a, cmd.Kind, *result.FinishedAt)
			if err != nil {
				return out, true
			}
			released = r.Observation.State != "active"
			effective = r.Verified && r.Observation.State == "active" && end.Before(r.Observation.ExpiresAt)
		}
	}
	switch {
	case ongoing || terminal && result.State == "failed" && !responseapi.ReleasesLease(cmd.Kind):
		out.value = 100
	case effective:
		out.value = 0
	case released || terminal && result.State == "succeeded":
		out.value = 75
	case t.updated.Before(end) && (t.state == "expired" || t.state == "cancelled" || t.state == "queued"):
		out.value = 75
	case t.updated.Before(end) && t.state == "unknown":
		out.value = -1
	case t.delivered != nil && t.delivered.Before(end):
		out.value = 50
	}
	return out, true
}

func loadRiskResponses(ctx context.Context, tx pgx.Tx, tenant string, end time.Time, facts map[string]*riskFact, ids []string, filtered bool, key ed25519.PublicKey) error {
	rows, err := tx.Query(ctx, `WITH links AS (
	 SELECT event_id,raw_sha256,id AS gateway,task_id,authorized_at,created_at,flow FROM gateway_block_requests
	 WHERE tenant_id=$1 AND event_id=ANY($2) AND created_at<$3 AND expires_at>now()
	 UNION ALL SELECT e.record->'result'->>'event_id',e.record->'result'->>'raw_sha256','',d.task_id,d.created_at,d.created_at,NULL::jsonb
	 FROM decision_evaluations e JOIN decision_responses d ON d.tenant_id=$1 AND d.evaluation_id=e.id
	 WHERE e.tenant_id=$1 AND e.record->'result'->>'event_id'=ANY($2) AND d.created_at<$3 AND d.expires_at>now()
	 UNION ALL SELECT r.event_id,r.digest,'',t.id,t.created_at,t.created_at,NULL::jsonb FROM (
	   SELECT p.id,p.alert->>'event_id' AS event_id,p.alert->>'raw_sha256' AS digest FROM playbook_runs p WHERE p.tenant_id=$1
	   AND p.alert->>'event_id'=ANY($2) AND p.expires_at>now()
	   UNION SELECT pe.run_id,pe.event_id,pe.raw_sha256 FROM playbook_run_events pe WHERE pe.tenant_id=$1 AND pe.event_id=ANY($2) AND pe.recorded_at<$3
	 ) r JOIN sensor_tasks t ON t.tenant_id=$1 AND t.playbook_run_id=r.id AND t.kind IN ('response.block','response.isolate') AND t.created_at<$3)
	 SELECT l.event_id,l.raw_sha256,l.gateway,l.authorized_at,l.flow,
	 (SELECT CASE WHEN v.verified_at<$3 AND v.state IN ('revoked','expired') THEN 'ended' ELSE 'uncertain' END
	  FROM response_emergency_revocations v JOIN response_emergencies e ON e.tenant_id=v.tenant_id AND e.id=v.emergency_id
	  WHERE v.tenant_id=$1 AND v.original_task_id=l.task_id AND e.started_at<$3 ORDER BY e.started_at DESC LIMIT 1),
	 COALESCE(t.id,''),COALESCE(t.kind,''),COALESCE(t.state,''),
	 COALESCE(t.command_sha256,''),t.command,t.signature,t.receipt,COALESCE(t.updated_at,l.created_at),COALESCE(t.created_at,l.created_at),t.last_delivery_at
	 FROM links l LEFT JOIN LATERAL (
	   SELECT * FROM sensor_tasks t WHERE t.tenant_id=$1 AND t.id=l.task_id AND t.retain_until>now()
	   UNION ALL SELECT f.* FROM sensor_tasks f JOIN sensor_tasks original ON original.tenant_id=$1 AND original.id=l.task_id
	    AND original.sensor_id=f.sensor_id AND original.registration_id=f.registration_id
	    WHERE f.tenant_id=$1 AND l.gateway='' AND f.kind IN ('response.read','response.revoke','response.isolation.read','response.release')
	    AND f.created_at<$3 AND f.retain_until>now() AND convert_from(f.command,'UTF8')::jsonb->'payload'->>'lease_id'=l.task_id
	   ORDER BY created_at DESC,id DESC LIMIT 1) t ON true`, tenant, ids, riskDBCutoff(end))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, sha, gateway string
		var emergency *string
		var authorized *time.Time
		var raw []byte
		var t riskTask
		if err := rows.Scan(&id, &sha, &gateway, &authorized, &raw, &emergency, &t.id, &t.kind, &t.state, &t.hash, &t.command, &t.signature, &t.receipt, &t.updated, &t.created, &t.delivered); err != nil {
			return err
		}
		f := facts[id]
		if f == nil || f.doc.RawSHA256 != sha {
			continue
		}
		if gateway != "" && (authorized == nil || !authorized.Before(end)) {
			g, err := gatewayObservation(f.doc)
			var flow gatewayblock.Flow
			if err == nil && json.Unmarshal(raw, &flow) == nil && flow == g.Flow {
				r := riskResponse{value: 75, ref: f.ref() + "/response"}
				for id := range f.association.assets {
					r.assets = append(r.assets, id)
				}
				f.responses = append(f.responses, r)
			}
			continue
		}
		if r, ok := t.read(f, end, filtered, gateway, key); ok {
			if emergency != nil && r.value != 100 {
				if *emergency == "ended" {
					r.value = 75
				} else {
					r.value = -1
				}
			}
			f.responses = append(f.responses, r)
		}
	}
	return rows.Err()
}

// 已登记的审批必须能核对评估摘要及具体目标。仅有模型建议不能构成待处置记录。
func loadRiskApprovals(ctx context.Context, tx pgx.Tx, tenant string, end time.Time, facts map[string]*riskFact, ids []string, filtered bool) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON(e.id) e.record,a.request,a.input_hash FROM decision_evaluations e
	 JOIN decision_response_approvals a ON a.tenant_id=$1 AND a.evaluation_id=e.id AND a.created_at<$3
	 WHERE e.tenant_id=$1 AND e.record->'result'->>'event_id'=ANY($2) AND e.created_at<$3 AND e.expires_at>$3 AND e.expires_at>now()
	 AND NOT EXISTS(SELECT 1 FROM decision_responses d WHERE d.tenant_id=$1 AND d.evaluation_id=e.id AND d.created_at<$3)
	 ORDER BY e.id,a.step DESC`, tenant, ids, riskDBCutoff(end))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw, request []byte
		var hash string
		if err := rows.Scan(&raw, &request, &hash); err != nil {
			return err
		}
		var e decision.Evaluation
		var req decision.ResponseRequest
		if json.Unmarshal(raw, &e) != nil || json.Unmarshal(request, &req) != nil || req.Validate() != nil || req.EvaluationSHA256 != e.SHA256 ||
			decisionResponseInput(e.ID, req) != hash {
			continue
		}
		sealed, err := e.Seal()
		f := facts[e.Result.EventID]
		if err != nil || sealed.SHA256 != e.SHA256 || e.Result.Status != "matched" || f == nil || f.doc.RawSHA256 != e.Result.RawSHA256 {
			continue
		}
		r := riskResponse{value: 75, ref: f.ref() + "/approval/" + e.SHA256}
		switch e.Result.CandidateAction {
		case decision.IsolateHost:
			if e.Isolation == nil || !e.Isolation.Matches(req) {
				continue
			}
			if f.association.assets[e.Isolation.AssetID] != nil {
				r.assets = []string{e.Isolation.AssetID}
			}
		case "block_source":
			for id := range f.association.owners[e.Result.TargetIP] {
				r.assets = append(r.assets, id)
			}
		default:
			continue
		}
		if !filtered || len(r.assets) > 0 {
			f.responses = append(f.responses, r)
		}
	}
	return rows.Err()
}
