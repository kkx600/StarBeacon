package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/playbook"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/triage"
	"github.com/kkx600/StarBeacon/internal/watchlist"
)

type publishedPlaybook struct {
	ID string
	playbook.Revision
	Definition playbook.Definition
	Actor      model.Principal
	At         time.Time
}

// 运行只保留冻结研判材料和处置所需的告警元数据。
type playbookMaterial struct {
	Alert    model.Alert     `json:"alert"`
	Evidence triage.Evidence `json:"evidence"`
}

func freezePlaybookMaterial(alert model.Alert) (playbookMaterial, error) {
	evidence, err := triage.Freeze(alert)
	if err != nil {
		return playbookMaterial{}, err
	}
	observation := model.Alert{TenantID: alert.TenantID, EventID: alert.EventID, RawSHA256: alert.RawSHA256, SensorID: alert.SensorID,
		RegistrationID: alert.RegistrationID, Severity: alert.Severity, Timestamp: alert.Timestamp, ObservedAt: alert.ObservedAt, ReceivedAt: alert.ReceivedAt,
		Source: model.Endpoint{IP: alert.Source.IP, Port: alert.Source.Port}, Destination: model.Endpoint{IP: alert.Destination.IP, Port: alert.Destination.Port}}
	observation.Event.Kind, observation.Event.Dataset = alert.Event.Kind, alert.Event.Dataset
	observation.Rule.ID, observation.Rule.Revision = alert.Rule.ID, alert.Rule.Revision
	observation.Network.Transport, observation.Suricata.FlowID = alert.Network.Transport, alert.Suricata.FlowID
	return playbookMaterial{Alert: observation, Evidence: evidence}, nil
}

func publishedPlaybooks(ctx context.Context, tx pgx.Tx, tenant string) ([]publishedPlaybook, error) {
	rows, err := tx.Query(ctx, `SELECT h.id,h.published_revision,v.sha256,v.definition,u.id,u.revision,h.published_at
		FROM playbooks h JOIN playbook_revisions v ON (v.tenant_id,v.playbook_id,v.revision)=(h.tenant_id,h.id,h.published_revision)
		JOIN users u ON u.tenant_id=h.tenant_id AND u.id=h.publisher_id AND u.revision=h.publisher_revision AND u.role='admin' AND u.active
		JOIN tenants t ON t.id=h.tenant_id AND t.active
		WHERE h.tenant_id=$1 AND v.definition ? 'automation' ORDER BY h.id FOR SHARE OF h`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []publishedPlaybook{}
	for rows.Next() {
		var item publishedPlaybook
		var raw []byte
		if err := rows.Scan(&item.ID, &item.Revision.Revision, &item.SHA256, &raw, &item.Actor.ID, &item.Actor.CredentialRevision, &item.At); err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &item.Definition) != nil || item.Definition.Automation == nil || len(item.Definition.Issues()) != 0 || playbook.Digest(item.Definition) != item.SHA256 {
			continue
		}
		item.Actor.Role, item.Actor.TenantID = "admin", tenant
		items = append(items, item)
	}
	return items, rows.Err()
}

// 与原告警投递共用稳定事件身份。事务失败由索引进程重投，已登记的事件不会重复启动。
func (p *Postgres) RecordAutomaticPlaybooks(ctx context.Context, tenant string, alerts []model.Alert) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var configured bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM playbooks h JOIN playbook_revisions v
			ON (v.tenant_id,v.playbook_id,v.revision)=(h.tenant_id,h.id,h.published_revision) WHERE h.tenant_id=$1 AND v.definition ? 'automation')`, tenant).Scan(&configured); err != nil || !configured {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, tenant+"/users"); err != nil {
			return err
		}
		if err := lockDecisionAutomation(ctx, tx, tenant); err != nil {
			return err
		}
		settings, err := decisionAutomationSettings(ctx, tx, tenant)
		if err != nil || settings.Paused || settings.EmergencyStopped {
			return err
		}
		items, err := publishedPlaybooks(ctx, tx, tenant)
		if err != nil || len(items) == 0 {
			return err
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		for _, alert := range alerts {
			if alert.TenantID != tenant || !settings.AllowsAutomatic(decision.Observe, minTime(alert.ObservedAt, alert.ReceivedAt)) ||
				alert.ObservedAt.Before(now.Add(-15*time.Minute)) || alert.ObservedAt.After(now.Add(2*time.Second)) || alert.ReceivedAt.After(now.Add(2*time.Second)) {
				continue
			}
			for _, item := range items {
				if alert.ObservedAt.Before(item.At) || alert.ReceivedAt.Before(item.At) || !matchPlaybookRule(*item.Definition.Automation, alert) {
					continue
				}
				bound, err := playbook.BindAlert(item.Definition, alert)
				if err != nil {
					continue
				}
				material, err := freezePlaybookMaterial(alert)
				if err != nil {
					continue
				}
				matches, err := matchPlaybookInventory(ctx, tx, tenant, *item.Definition.Automation, bound, material.Evidence)
				if err != nil {
					return err
				}
				if !matches {
					continue
				}
				if err := admitAutomaticPlaybook(ctx, tx, item, bound, material, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func matchPlaybookRule(config playbook.Automation, alert model.Alert) bool {
	if len(config.RuleIDs) == 0 && len(config.RuleFamilies) == 0 || slices.Contains(config.RuleIDs, alert.Rule.ID) {
		return true
	}
	if alert.Event.Dataset != "suricata.eve" || len(config.RuleFamilies) == 0 {
		return false
	}
	var original struct {
		Alert struct {
			Category string `json:"category"`
		} `json:"alert"`
	}
	return json.Unmarshal([]byte(alert.Event.Original), &original) == nil && slices.Contains(config.RuleFamilies, original.Alert.Category)
}

func matchPlaybookInventory(ctx context.Context, tx pgx.Tx, tenant string, config playbook.Automation, alert playbook.Alert, e triage.Evidence) (bool, error) {
	if len(config.AssetGroups) == 0 && len(config.NetworkDomains) == 0 {
		return true, nil
	}
	if e.Endpoint != nil {
		_, target, err := resolveIsolation(ctx, tx, tenant, e)
		if errors.Is(err, responseapi.ErrHostBinding) || errors.Is(err, watchlist.ErrProtected) || errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		var match bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM inventory_objects WHERE tenant_id=$1 AND kind='assets' AND active
			AND id=$2 AND revision=$3 AND (cardinality($4::text[])=0 OR data->>'group_id'=ANY($4))
			AND (cardinality($5::text[])=0 OR data->>'network_domain'=ANY($5)))`, tenant, target.AssetID, target.AssetRevision,
			append([]string{}, config.AssetGroups...), append([]string{}, config.NetworkDomains...)).Scan(&match)
		return match, err
	}
	target := alert.DestinationIP
	if _, canonical, err := alert.Endpoints(); err == nil {
		target = canonical
	}
	if !responseapi.ValidTarget(target) {
		return false, nil
	}
	var match bool
	err := tx.QueryRow(ctx, `WITH assets AS (
		SELECT data FROM inventory_objects a WHERE a.tenant_id=$1 AND a.kind='assets' AND a.active
		AND EXISTS(SELECT 1 FROM jsonb_array_elements(a.data->'interfaces') f, jsonb_array_elements_text(f->'ips') ip WHERE ip::inet=$2::text::inet)
	) SELECT (cardinality($3::text[])=0 OR EXISTS(SELECT 1 FROM assets WHERE data->>'group_id'=ANY($3)))
	AND (cardinality($4::text[])=0 OR EXISTS(SELECT 1 FROM assets WHERE data->>'network_domain'=ANY($4)) OR EXISTS(
	 SELECT 1 FROM inventory_objects n WHERE n.tenant_id=$1 AND n.kind='networks' AND n.active AND n.data->>'purpose'<>'excluded'
	 AND n.data->>'network_domain'=ANY($4) AND $2::text::inet <<= (n.data->>'prefix')::cidr))`,
		tenant, target, append([]string{}, config.AssetGroups...), append([]string{}, config.NetworkDomains...)).Scan(&match)
	return match, err
}

func admitAutomaticPlaybook(ctx context.Context, tx pgx.Tx, item publishedPlaybook, alert playbook.Alert, material playbookMaterial, now time.Time) error {
	tenant := item.Actor.TenantID
	var recorded bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM playbook_run_events WHERE tenant_id=$1 AND playbook_id=$2 AND revision=$3 AND event_id=$4)`,
		tenant, item.ID, item.Revision.Revision, alert.EventID).Scan(&recorded); err != nil || recorded {
		return err
	}
	trigger := item.Definition.Steps[0]
	config := item.Definition.Automation
	target := alert.EventID
	if e := material.Evidence.Endpoint; e != nil {
		target = "endpoint/" + alert.SensorID + "/" + alert.RegistrationID + "/" + e.DeviceID + "/" + e.HostID
	} else if source, destination, err := alert.Endpoints(); err == nil {
		target = source + "/" + destination
	}
	target = Hash(target)
	var runID string
	err := tx.QueryRow(ctx, `SELECT id FROM playbook_runs WHERE tenant_id=$1 AND playbook_id=$2 AND revision=$3 AND target_key=$4
		AND created_at>$5 AND expires_at>$6 AND automation->>'state'<>'skipped' ORDER BY created_at DESC,id DESC LIMIT 1 FOR UPDATE`,
		tenant, item.ID, item.Revision.Revision, target, now.Add(-time.Duration(config.CooldownSeconds)*time.Second), now).Scan(&runID)
	if err == nil {
		if _, err := tx.Exec(ctx, `UPDATE playbook_runs SET automation=jsonb_set(automation,'{merged_count}',
			to_jsonb(COALESCE((automation->>'merged_count')::bigint,0)+1)) WHERE tenant_id=$1 AND id=$2`, tenant, runID); err != nil {
			return err
		}
		return recordPlaybookEvent(ctx, tx, item, runID, alert, now, "playbook.run.merge")
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var recent, tenantRecent int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE playbook_id=$2 AND created_at>$3),count(*) FROM playbook_runs
		WHERE tenant_id=$1 AND created_at>$4 AND (automation IS NULL OR automation->>'state'<>'skipped')`,
		tenant, item.ID, now.Add(-time.Hour), now.Add(-24*time.Hour)).Scan(&recent, &tenantRecent); err != nil {
		return err
	}
	runID = RandomID("pbr_")
	first, _ := item.Definition.Step(trigger.Flow.Next)
	deadline := now.Add(first.Timeout())
	state := playbook.Execution{State: "queued", StepID: first.Flow.ID, Attempt: 1, Deadline: &deadline}
	var due *time.Time = &now
	audit := "playbook.run.auto_start"
	outcome := "alert_verified"
	if recent >= config.MaxHourlyRuns || tenantRecent >= 200 {
		state = playbook.Execution{State: "skipped", Code: "hourly_quota"}
		due, audit, outcome = nil, "playbook.run.skip", "hourly_quota"
	}
	results := []playbook.Result{{StepID: trigger.Flow.ID, Kind: "trigger", At: now, Reference: alert.EventID, Outcome: outcome}}
	key := Hash(item.ID + "/" + strconv.FormatInt(item.Revision.Revision, 10) + "/" + alert.EventID)
	if _, err := tx.Exec(ctx, `INSERT INTO playbook_runs(tenant_id,id,owner_id,playbook_id,revision,key_hash,alert,results,created_at,expires_at,
		automation,due_at,material,target_key,actor_revision)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$9::timestamptz+make_interval(days=>COALESCE(
		 (SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180)),$10,$11,$12,$13,$14)`,
		tenant, runID, item.Actor.ID, item.ID, item.Revision.Revision, key, alert, results, now, state, due, material, target, item.Actor.CredentialRevision); err != nil {
		return err
	}
	return recordPlaybookEvent(ctx, tx, item, runID, alert, now, audit)
}

func recordPlaybookEvent(ctx context.Context, tx pgx.Tx, item publishedPlaybook, runID string, alert playbook.Alert, now time.Time, audit string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO playbook_run_events(tenant_id,playbook_id,revision,event_id,raw_sha256,run_id,recorded_at)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, item.Actor.TenantID, item.ID, item.Revision.Revision, alert.EventID, alert.RawSHA256, runID, now); err != nil {
		return err
	}
	return insertOperationAudit(ctx, tx, item.Actor, audit, runID, runID)
}
