package store

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/triage"
	"github.com/kkx600/StarBeacon/internal/watchlist"
)

type DecisionGatewayOption struct {
	decision.GatewayPolicyRef
	SensorID       string `json:"sensor_id"`
	RegistrationID string `json:"registration_id"`
}

func (p *Postgres) DecisionGatewayOptions(ctx context.Context, u model.Principal) ([]DecisionGatewayOption, error) {
	out := []DecisionGatewayOption{}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := decisionPolicyUser(ctx, tx, u, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id,revision,definition->>'sensor_id',definition->>'registration_id'
			FROM gateway_block_policies WHERE tenant_id=$1 AND definition->>'trigger' IN ('review','managed_review')
			AND definition->>'enabled'='true' AND (definition->>'valid_until')::timestamptz>now() ORDER BY id`, u.TenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var option DecisionGatewayOption
			if err := rows.Scan(&option.ID, &option.Revision, &option.SensorID, &option.RegistrationID); err != nil {
				return err
			}
			out = append(out, option)
		}
		return rows.Err()
	})
	return out, err
}

func decisionChannelLimit(ctx context.Context, tx pgx.Tx, policy decision.Record, e decision.Evaluation, now time.Time) (string, error) {
	limit, cooldown := 10, 300
	if c := policy.Definition.Continuous.Automatic; c != nil {
		limit, cooldown = c.MaxHourlyActions, c.CooldownSeconds
	}
	var count int
	var repeated bool
	err := tx.QueryRow(ctx, `WITH effects AS (
		SELECT event_id,raw_sha256,created_at FROM decision_continuous_runs
		  WHERE tenant_id=$1 AND policy_id=$2 AND state='queued' AND record ? 'channel' AND created_at>$5
		UNION ALL SELECT e.record->'result'->>'event_id',e.record->'result'->>'raw_sha256',r.created_at
		  FROM decision_responses r JOIN decision_evaluations e ON e.tenant_id=r.tenant_id AND e.id=r.evaluation_id
		  WHERE r.tenant_id=$1 AND e.policy_id=$2 AND r.record ? 'channel' AND r.created_at>$5
	) SELECT count(*) FILTER(WHERE created_at>$6),COALESCE(bool_or(event_id=$3 AND raw_sha256=$4 AND created_at>$7),false) FROM effects`,
		policy.TenantID, policy.ID, e.Result.EventID, e.Result.RawSHA256,
		now.Add(-time.Duration(max(3600, cooldown))*time.Second), now.Add(-time.Hour),
		now.Add(-time.Duration(cooldown)*time.Second)).Scan(&count, &repeated)
	if err != nil {
		return "", err
	}
	if repeated {
		return "event_already_authorized", nil
	}
	if count >= limit {
		return "hourly_quota", nil
	}
	return "", nil
}

func enqueueDecisionChannel(ctx context.Context, tx pgx.Tx, u model.Principal, policy decision.Record, e decision.Evaluation,
	alert *model.Alert, automatic bool, now time.Time) (*decision.ResponseChannelRecord, error) {
	out := &decision.ResponseChannelRecord{Action: policy.Definition.CandidateAction, RecordID: e.ID}
	if out.Action == decision.NotifyResponse {
		return out, queueResponseNotice(ctx, tx, u.TenantID, notify.ResponseEvent{
			Kind: notify.ResponseDecisionNotification, ObjectID: e.ID, OccurredAt: now,
		})
	}
	ref := policy.Definition.Continuous.Gateway
	if alert == nil || ref == nil || alert.TenantID != u.TenantID || alert.EventID != e.Result.EventID || alert.RawSHA256 != e.Result.RawSHA256 {
		return nil, gatewayblock.ErrIneligible
	}
	evidence, err := triage.Freeze(*alert)
	if err != nil || evidence.SHA256 != e.Result.EvidenceSHA256 {
		return nil, gatewayblock.ErrIneligible
	}
	if err := lockGatewayBlocks(ctx, tx, u.TenantID); err != nil {
		return nil, err
	}
	material, err := gatewayObservation(*alert)
	if err != nil {
		return nil, gatewayblock.ErrIneligible
	}
	binding, err := gatewayPolicy(ctx, tx, u.TenantID, ref.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, gatewayblock.ErrIneligible
	}
	if err != nil {
		return nil, err
	}
	settings, err := gatewaySettings(ctx, tx, u.TenantID)
	if err != nil {
		return nil, err
	}
	if binding.Revision != ref.Revision || binding.Definition.Trigger != gatewayblock.Review || !material.qualifies(binding, settings, now) {
		return nil, gatewayblock.ErrIneligible
	}
	for _, value := range policy.Definition.ProtectedPrefixes {
		prefix := netip.MustParsePrefix(value)
		for _, target := range []netip.Addr{material.Flow.SourceIP, material.Flow.DestinationIP} {
			if prefix.Contains(target) {
				return nil, watchlist.ErrProtected
			}
		}
	}
	if err := tx.QueryRow(ctx, `SELECT revision FROM alert_assessments
		WHERE tenant_id=$1 AND event_id=$2 AND raw_sha256=$3 AND record->'spec'->>'verdict'='confirmed'
		AND expires_at>now() FOR SHARE`, u.TenantID, material.EventID, material.RawSHA256).Scan(&material.AssessmentRevision); errors.Is(err, pgx.ErrNoRows) {
		return nil, gatewayblock.ErrIneligible
	} else if err != nil {
		return nil, err
	}
	if _, err := gatewayProtection(ctx, tx, u.TenantID, material, now); err != nil {
		return nil, err
	}
	count, err := pendingGatewayCount(ctx, tx, u.TenantID)
	if err != nil {
		return nil, err
	}
	if count >= gatewayPendingLimit {
		return nil, gatewayblock.ErrLimit
	}
	material.KeyHash = Hash("decision-gateway/" + e.ID)
	outcome, err := insertGatewayRequest(ctx, tx, u.TenantID, material, binding, u.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO decision_gateway_origins(
		tenant_id,request_id,policy_id,policy_revision,definition_sha256,actor_id,actor_revision,automatic)
		SELECT $1,$2,$3,$4,$5,$6,u.revision,$7 FROM users u WHERE u.tenant_id=$1 AND u.id=$6`,
		u.TenantID, outcome.ID, policy.ID, policy.Revision, policy.DefinitionSHA256, u.ID, automatic)
	out.RecordID = outcome.ID
	return out, err
}

func decisionGatewayHighImpact(ctx context.Context, tx pgx.Tx, tenant string, addresses []string, lease, smallLimit int) (bool, error) {
	d := decision.Definition{SmallBlockMaxSeconds: smallLimit}
	for _, ip := range addresses {
		if !d.SmallSourceBlock(ip, lease, false) {
			return true, nil
		}
		managed, err := decisionManagedSource(ctx, tx, tenant, ip)
		if err != nil || managed {
			return managed, err
		}
	}
	return false, nil
}

func decisionGatewayDispatchable(ctx context.Context, tx pgx.Tx, tenant string, r gatewayEvidence, lease int, settings decision.AutomationSettings) (owned bool, allowed bool, err error) {
	var automatic, valid bool
	var level string
	var smallLimit int
	err = tx.QueryRow(ctx, `SELECT o.automatic,
		COALESCE((o.actor_id=$3 AND h.active AND v.definition_sha256=o.definition_sha256 AND u.active
		  AND (u.role='admin' OR u.decision_policy_access) AND u.revision=o.actor_revision AND t.active),false),
		COALESCE(v.definition->>'automation_level',CASE v.definition->>'mode' WHEN 'automatic' THEN 'full' WHEN 'approval' THEN 'approval' ELSE 'observe' END,'observe'),
		COALESCE((v.definition->>'small_block_max_seconds')::int,0)
		FROM decision_gateway_origins o
		LEFT JOIN decision_policies h ON h.tenant_id=o.tenant_id AND h.id=o.policy_id AND h.revision=o.policy_revision
		LEFT JOIN decision_policy_revisions v ON v.tenant_id=h.tenant_id AND v.policy_id=h.id AND v.revision=h.revision
		LEFT JOIN users u ON u.tenant_id=o.tenant_id AND u.id=o.actor_id
		JOIN tenants t ON t.id=o.tenant_id
		WHERE o.tenant_id=$1 AND o.request_id=$2`, tenant, r.ID, r.ActorID).Scan(&automatic, &valid, &level, &smallLimit)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil || !valid {
		return true, false, err
	}
	effective := settings.Effective(decision.Level(level))
	if automatic {
		required := decision.Conditional
		high, err := decisionGatewayHighImpact(ctx, tx, tenant, []string{r.Flow.SourceIP.String(), r.Flow.DestinationIP.String()}, lease, smallLimit)
		if err != nil {
			return true, false, err
		}
		if high {
			required = decision.Full
		}
		return true, !effective.Below(required) && settings.AllowsAutomatic(required, minTime(r.EventAt, r.ObservedAt)), nil
	}
	return true, effective != decision.Observe, nil
}

func qualifyManualChannel(ctx context.Context, tx pgx.Tx, u model.Principal, evaluation decision.Evaluation,
	policy decision.Record, job triage.Job, evidence triage.Evidence, request decision.ResponseRequest, now time.Time) error {
	if request.Channel != policy.Definition.CandidateAction || request.EvaluationSHA256 != evaluation.SHA256 ||
		policy.Revision != evaluation.Policy.Revision || policy.DefinitionSHA256 != evaluation.Policy.DefinitionSHA256 {
		return decision.ErrSource
	}
	settings, err := decisionAutomationSettings(ctx, tx, u.TenantID)
	if err != nil {
		return err
	}
	if settings.Effective(policy.Definition.Level()) == decision.Observe {
		return decision.ErrPermission
	}
	plan, err := decisionPlanForConfirmation(ctx, tx, u, evaluation.ID, now)
	if err != nil {
		return err
	}
	if plan == nil && (policy.Definition.Mode != "approval" || !evaluation.Result.EvaluatedAt.Add(decision.ConfirmationWindow).After(now)) {
		return decision.ErrPlanClosed
	}
	if plan != nil && (plan.Run.Plan == nil || plan.Run.Plan.Action != request.Channel || plan.Run.EvaluationSHA256 != evaluation.SHA256) {
		return decision.ErrSource
	}
	bound, err := decisionProviderCurrent(ctx, tx, u.TenantID, *policy.Definition.Continuous, job)
	if err != nil {
		return err
	}
	if !bound || decision.VerifyChannelEvidence(ctx, evaluation, policy, job, evidence, now) != nil {
		return decision.ErrSource
	}
	code, err := decisionChannelLimit(ctx, tx, policy, evaluation, now)
	if err != nil {
		return err
	}
	if code == "hourly_quota" {
		return decision.ErrQuota
	}
	if code != "" {
		return decision.ErrPlanClosed
	}
	return nil
}

func checkChannelRun(ctx context.Context, tx pgx.Tx, u model.Principal, policy decision.Record, e decision.Evaluation,
	job triage.Job, source triage.Evidence, alert *model.Alert, level decision.Level, run *decision.ContinuousRecord) error {
	now := run.CreatedAt
	config := policy.Definition.Continuous
	if config.Automatic != nil && (decisionFact(source, "sensor.id") != config.Automatic.SensorID ||
		decisionFact(source, "sensor.registration") != config.Automatic.RegistrationID) {
		run.Code = "sensor_binding_changed"
		return nil
	}
	if err := decision.VerifyChannelEvidence(ctx, e, policy, job, source, now); err != nil {
		run.Code = "evidence_changed"
		return nil
	}
	code, err := decisionChannelLimit(ctx, tx, policy, e, now)
	if err != nil || code != "" {
		run.Code = code
		return err
	}
	if run.Plan.Action == decision.BlockConnection {
		if alert == nil || config.Gateway == nil {
			run.Code = "device_unavailable"
			return nil
		}
		binding, err := gatewayPolicy(ctx, tx, u.TenantID, config.Gateway.ID)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && binding.Revision != config.Gateway.Revision {
			run.Code = "device_unavailable"
			return nil
		}
		if err != nil {
			return err
		}
		high, err := decisionGatewayHighImpact(ctx, tx, u.TenantID, []string{alert.Source.IP, alert.Destination.IP},
			binding.Definition.LeaseSeconds, policy.Definition.SmallBlockMaxSeconds)
		if err != nil {
			return err
		}
		if high {
			run.Plan.Impact = "high"
		}
	}
	if level == decision.Approval || level == decision.Conditional && run.Plan.Impact == "high" {
		recorded, err := decisionEventHasPlan(ctx, tx, policy, e.ID, e.Result.EventID, e.Result.RawSHA256)
		if err != nil {
			return err
		}
		if recorded {
			run.Code = "plan_already_recorded"
		} else {
			markPlanPending(policy, e, job, run)
			if alert != nil && run.Plan.Action == decision.BlockConnection && run.Plan.ConfirmUntil != nil {
				deadline := minTime(*run.Plan.ConfirmUntil, minTime(alert.Timestamp, minTime(alert.ObservedAt, alert.ReceivedAt)).Add(gatewayblock.ReviewFreshness)).UTC().Truncate(time.Microsecond)
				if deadline.After(now) {
					run.Plan.ConfirmUntil = &deadline
				} else {
					run.State, run.Code, run.Plan.ConfirmUntil = "skipped", "device_unavailable", nil
				}
			}
		}
		return nil
	}
	delivery, err := enqueueDecisionChannel(ctx, tx, u, policy, e, alert, true, now)
	switch {
	case err == nil:
		run.State, run.Code, run.Channel = "queued", "policy_authorized", delivery
	case errors.Is(err, gatewayblock.ErrIneligible):
		run.Code = "device_unavailable"
	case errors.Is(err, watchlist.ErrProtected):
		run.Code = "target_protected"
	case errors.Is(err, ErrConflict):
		run.Code = "event_already_authorized"
	case errors.Is(err, gatewayblock.ErrLimit):
		run.Code = "tenant_quota"
	default:
		return err
	}
	return nil
}
