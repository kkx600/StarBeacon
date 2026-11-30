package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
)

var ErrIncidentAsset = errors.New("案件资产须为本租户已登记并启用的资产")

func incidentAssets(ctx context.Context, tx pgx.Tx, tenant string, ids []string, requireActive bool) (map[string]inventory.Asset, error) {
	assets := make(map[string]inventory.Asset, len(ids))
	if len(ids) == 0 {
		return assets, nil
	}
	rows, err := tx.Query(ctx, `SELECT id,data FROM inventory_objects
		WHERE tenant_id=$1 AND kind='assets' AND id=ANY($2::text[]) AND active ORDER BY id FOR SHARE`, tenant, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var data []byte
		var asset inventory.Asset
		if err := rows.Scan(&id, &data); err != nil {
			return nil, err
		}
		if json.Unmarshal(data, &asset) != nil || !asset.Active {
			return nil, ErrIncidentAsset
		}
		assets[id] = asset
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if requireActive && len(assets) != len(ids) {
		return nil, ErrIncidentAsset
	}
	return assets, nil
}

func readIncidentSettings(ctx context.Context, tx pgx.Tx, tenant string) (incident.Settings, error) {
	result := incident.DefaultSettings()
	var revision int64
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT revision,definition FROM incident_workflow_settings WHERE tenant_id=$1`, tenant).Scan(&revision, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err == nil && (json.Unmarshal(raw, &result) != nil || result.Revision != revision || result.Validate() != nil) {
		err = errors.New("事件调查设置记录无效")
	}
	return result, err
}

func (p *Postgres) IncidentSettings(ctx context.Context, user model.Principal) (incident.Settings, error) {
	var result incident.Settings
	if user.Role != "admin" || !incidentPrincipal(user) {
		return result, incident.ErrInput
	}
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		var err error
		result, err = readIncidentSettings(ctx, tx, user.TenantID)
		return err
	})
	return result, err
}

func (p *Postgres) SaveIncidentSettings(ctx context.Context, user model.Principal, input incident.Settings, requestID string) (incident.Settings, error) {
	if user.Role != "admin" || !incidentPrincipal(user) || input.Validate() != nil || input.Revision == (1<<53)-1 {
		return incident.Settings{}, incident.ErrInput
	}
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, user.TenantID+"/incidents"); err != nil {
			return err
		}
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		current, err := readIncidentSettings(ctx, tx, user.TenantID)
		if err != nil {
			return err
		}
		if current.Revision != input.Revision {
			return ErrConflict
		}
		for _, rule := range input.Rules {
			if !rule.Enabled {
				continue
			}
			if _, err := incidentAssets(ctx, tx, user.TenantID, rule.AssetIDs, true); err != nil {
				return err
			}
			if err := lockIncidentUser(ctx, tx, user.TenantID, rule.OwnerID, "", 0); errors.Is(err, pgx.ErrNoRows) {
				return ErrIncidentOwner
			} else if err != nil {
				return err
			}
		}
		input.Revision++
		raw, _ := json.Marshal(input)
		if _, err := tx.Exec(ctx, `INSERT INTO incident_workflow_settings(tenant_id,revision,definition)
			VALUES($1,$2,$3) ON CONFLICT(tenant_id) DO UPDATE SET revision=EXCLUDED.revision,definition=EXCLUDED.definition`, user.TenantID, input.Revision, raw); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, user, "incidents.workflow_settings.save", user.TenantID, requestID)
	})
	return input, err
}

// 告警研判事务在评估前已锁定租户案件写入。命中规则、建案、分派及研判记录一同提交。
func escalateConfirmedAlert(ctx context.Context, tx pgx.Tx, user model.Principal, source model.Alert, result *assessment.Record, requestID string) error {
	if !contract.ValidID(source.SensorID) || source.Timestamp.IsZero() || source.ObservedAt.IsZero() {
		return ErrAlertIdentity
	}
	var linkedID, linkedDigest string
	err := tx.QueryRow(ctx, `SELECT incident_id,raw_sha256 FROM incident_alert_links
		WHERE tenant_id=$1 AND event_id=$2`, user.TenantID, source.EventID).Scan(&linkedID, &linkedDigest)
	if err == nil {
		if linkedDigest != source.RawSHA256 {
			return ErrAlertIdentity
		}
		result.IncidentID = linkedID
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	settings, err := readIncidentSettings(ctx, tx, user.TenantID)
	if err != nil {
		return err
	}
	for _, rule := range settings.Rules {
		if !rule.Enabled || !slices.Contains(rule.Severity, source.Severity) {
			continue
		}
		assets, err := incidentAssets(ctx, tx, user.TenantID, rule.AssetIDs, false)
		if err != nil {
			return err
		}
		matched := matchIncidentAssets(rule.AssetIDs, assets, source)
		if len(matched) == 0 {
			continue
		}
		if err := lockIncidentUser(ctx, tx, user.TenantID, rule.OwnerID, "", 0); errors.Is(err, pgx.ErrNoRows) {
			result.EscalationIssue = "assignee_unavailable"
			return nil
		} else if err != nil {
			return err
		}
		ref := incident.AlertRef{EventID: source.EventID, SHA256: source.RawSHA256}
		frozen := incident.AlertEvidence{AlertRef: ref, SensorID: source.SensorID, ObservedAt: source.ObservedAt, EventTime: source.Timestamp}
		ruleEvidence := &incident.Escalation{RuleID: rule.ID, SettingsRevision: settings.Revision, AssessmentRevision: result.Revision, AssetIDs: matched}
		spec := incident.Spec{Title: "告警自动升级", Summary: "已确认威胁命中自动建案规则，来源与命中资产见关联证据。", Category: "abnormal",
			Severity: source.Severity, Status: "open", OwnerID: rule.OwnerID, AssetIDs: matched}
		key := Hash("incident-escalation/" + source.EventID + "/" + source.RawSHA256)
		var created incident.Record
		if err := writeIncidentTx(ctx, tx, user, "", key, "auto_create", key, 0, spec, "根据已确认威胁和启用规则自动建案", []incident.AlertEvidence{frozen}, ruleEvidence, requestID, &created); err != nil {
			return err
		}
		result.IncidentID = created.ID
		return nil
	}
	return nil
}

func matchIncidentAssets(ids []string, assets map[string]inventory.Asset, source model.Alert) []string {
	var matched []string
	for _, id := range ids {
		asset, found := assets[id]
		if !found {
			continue
		}
		endpoint := source.DeviceEndpoint
		binding := asset.EDR
		if endpoint != nil {
			if binding != nil && binding.SensorID == source.SensorID && binding.RegistrationID == source.RegistrationID &&
				binding.ConnectorID == endpoint.PluginID && binding.DeviceID == endpoint.DeviceID && binding.HostID == endpoint.HostID {
				matched = append(matched, id)
			}
			continue
		}
		if strings.HasPrefix(source.Event.Dataset, "设备告警 · ") {
			continue
		}
		if slices.ContainsFunc(asset.Interfaces, func(iface inventory.Interface) bool {
			return slices.Contains(iface.IPs, source.Source.IP) || slices.Contains(iface.IPs, source.Destination.IP)
		}) {
			matched = append(matched, id)
		}
	}
	return matched
}
