package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/playbook"
)

const playbookHeaders = ` FROM playbooks h JOIN playbook_revisions v ON (v.tenant_id,v.playbook_id,v.revision)=(h.tenant_id,h.id,h.revision)
	LEFT JOIN playbook_revisions p ON (p.tenant_id,p.playbook_id,p.revision)=(h.tenant_id,h.id,h.published_revision)`
const playbookColumns = `h.id,h.owner_id,v.revision,h.published_revision,COALESCE(p.sha256,''),v.definition,v.sha256,h.updated_at`

func readPlaybook(row pgx.Row) (playbook.Record, error) {
	var item playbook.Record
	var raw []byte
	if err := row.Scan(&item.ID, &item.OwnerID, &item.Revision, &item.PublishedRevision, &item.PublishedSHA256, &raw, &item.SHA256, &item.UpdatedAt); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item.Definition) != nil || !item.Definition.ValidDraft() || playbook.Digest(item.Definition) != item.SHA256 {
		return item, playbook.ErrSource
	}
	return item, nil
}

func playbookActor(ctx context.Context, tx pgx.Tx, u model.Principal) error {
	err := decisionPolicyUser(ctx, tx, u, true)
	if errors.Is(err, decision.ErrPermission) {
		return playbook.ErrPermission
	}
	return err
}

func playbookPageValid(cursor string, limit int) bool {
	return (cursor == "" || contract.ValidID(cursor)) && limit >= 1 && limit <= 100
}

func (p *Postgres) Playbooks(ctx context.Context, u model.Principal, cursor string, limit int) (playbook.Page[playbook.Record], error) {
	out := playbook.Page[playbook.Record]{Items: []playbook.Record{}}
	if !playbookPageValid(cursor, limit) {
		return out, playbook.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := playbookActor(ctx, tx, u); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+playbookColumns+playbookHeaders+` WHERE h.tenant_id=$1 AND h.id>$2 ORDER BY h.id LIMIT $3`, u.TenantID, cursor, limit+1)
		if err != nil {
			return err
		}
		out.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (playbook.Record, error) { return readPlaybook(row) })
		return err
	})
	if len(out.Items) > limit {
		out.Items = out.Items[:limit]
		out.NextCursor = out.Items[limit-1].ID
	}
	return out, err
}

func (p *Postgres) Playbook(ctx context.Context, u model.Principal, id string) (playbook.Record, error) {
	var out playbook.Record
	if !contract.ValidID(id) {
		return out, playbook.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := playbookActor(ctx, tx, u); err != nil {
			return err
		}
		var err error
		out, err = readPlaybook(tx.QueryRow(ctx, `SELECT `+playbookColumns+playbookHeaders+` WHERE h.tenant_id=$1 AND h.id=$2`, u.TenantID, id))
		return err
	})
	return out, err
}

type PlaybookOption struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Revision int64  `json:"revision,omitempty"`
}

type PlaybookOptions struct {
	Models    []PlaybookOption `json:"models"`
	Gateways  []PlaybookOption `json:"gateways"`
	Approvers []PlaybookOption `json:"approvers"`
	Channels  []PlaybookOption `json:"channels"`
}

// PlaybookOptions 仅返回编排绑定所需的公开字段。
func (p *Postgres) PlaybookOptions(ctx context.Context, u model.Principal) (PlaybookOptions, error) {
	var out PlaybookOptions
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := playbookActor(ctx, tx, u); err != nil {
			return err
		}
		queries := []struct {
			target *[]PlaybookOption
			sql    string
		}{
			{&out.Models, `SELECT id,public->>'name' AS name,revision FROM model_providers
				WHERE tenant_id=$1 AND public->>'enabled'='true' AND public->>'has_key'='true'`},
			{&out.Gateways, `SELECT id,definition->>'name' AS name,revision FROM gateway_block_policies
			WHERE tenant_id=$1 AND definition->>'enabled'='true' AND definition->>'trigger' IN ('review','managed_review')
				AND NOT (definition ? 'follow_up') AND (definition->>'valid_until')::timestamptz>now()`},
			{&out.Approvers, `SELECT id,username AS name,0::bigint AS revision FROM users
				WHERE tenant_id=$1 AND active AND (role='admin' OR decision_policy_access)`},
			{&out.Channels, `SELECT id,name,0::bigint AS revision FROM notification_channels
				WHERE tenant_id=$1 AND enabled AND streams ? 'response'`},
		}
		for _, query := range queries {
			rows, err := tx.Query(ctx, query.sql+` ORDER BY id LIMIT 100`, u.TenantID)
			if err != nil {
				return err
			}
			*query.target, err = pgx.CollectRows(rows, pgx.RowToStructByName[PlaybookOption])
			if err != nil {
				return err
			}
			if *query.target == nil {
				*query.target = []PlaybookOption{}
			}
		}
		return nil
	})
	return out, err
}

func (p *Postgres) SavePlaybook(ctx context.Context, u model.Principal, id, key string, change playbook.Change) (playbook.Record, error) {
	var out playbook.Record
	if !change.Definition.ValidDraft() || !contract.ValidID(key) || len(key) < 8 || change.ExpectedRevision < 0 || change.ExpectedRevision >= playbook.MaxRevision ||
		id == "" && change.ExpectedRevision != 0 || id != "" && (!contract.ValidID(id) || change.ExpectedRevision == 0) {
		return out, playbook.ErrInput
	}
	digest := playbook.Digest(change.Definition)
	raw, err := json.Marshal(change.Definition)
	if err != nil {
		return out, playbook.ErrInput
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := playbookActor(ctx, tx, u); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, u.TenantID+"/playbooks"); err != nil {
			return err
		}
		prior, err := readPlaybook(tx.QueryRow(ctx, `SELECT h.id,v.owner_id,v.revision,h.published_revision,COALESCE(b.sha256,''),v.definition,v.sha256,v.created_at
			FROM playbook_revisions v JOIN playbooks h ON (h.tenant_id,h.id)=(v.tenant_id,v.playbook_id)
			LEFT JOIN playbook_revisions b ON (b.tenant_id,b.playbook_id,b.revision)=(h.tenant_id,h.id,h.published_revision)
			WHERE v.tenant_id=$1 AND v.owner_id=$2 AND v.key_hash=$3`, u.TenantID, u.ID, Hash(key)))
		if err == nil {
			if id != "" && prior.ID != id || prior.Revision != change.ExpectedRevision+1 || prior.SHA256 != digest {
				return ErrConflict
			}
			out = prior
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if id == "" {
			var count int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM playbooks WHERE tenant_id=$1`, u.TenantID).Scan(&count); err != nil {
				return err
			}
			if count >= 100 {
				return playbook.ErrLimit
			}
			id = RandomID("pb_")
			if _, err := tx.Exec(ctx, `INSERT INTO playbooks(tenant_id,id,owner_id,revision) VALUES($1,$2,$3,1)`, u.TenantID, id, u.ID); err != nil {
				return err
			}
		} else {
			result, err := tx.Exec(ctx, `UPDATE playbooks h SET revision=h.revision+1,updated_at=clock_timestamp()
				FROM playbook_revisions v WHERE h.tenant_id=$1 AND h.id=$2 AND h.owner_id=$3 AND h.revision=$4
				AND (v.tenant_id,v.playbook_id,v.revision)=(h.tenant_id,h.id,h.revision)
				AND (v.definition ? 'automation')=$5`, u.TenantID, id, u.ID, change.ExpectedRevision, change.Definition.Automation != nil)
			if err != nil {
				return err
			}
			if result.RowsAffected() != 1 {
				return ErrConflict
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO playbook_revisions(tenant_id,playbook_id,revision,owner_id,key_hash,definition,sha256) VALUES($1,$2,$3,$4,$5,$6,$7)`, u.TenantID, id, change.ExpectedRevision+1, u.ID, Hash(key), raw, digest); err != nil {
			return err
		}
		out, err = readPlaybook(tx.QueryRow(ctx, `SELECT `+playbookColumns+playbookHeaders+` WHERE h.tenant_id=$1 AND h.id=$2`, u.TenantID, id))
		if err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "playbook.save", id, model.RequestMetadataFrom(ctx).RequestID)
	})
	return out, err
}

func (p *Postgres) ValidatePlaybook(ctx context.Context, u model.Principal, d playbook.Definition) ([]playbook.Issue, error) {
	if !d.ValidDraft() {
		return nil, playbook.ErrInput
	}
	var issues []playbook.Issue
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := playbookActor(ctx, tx, u); err != nil {
			return err
		}
		var err error
		issues, err = playbookIssues(ctx, tx, u.TenantID, d)
		return err
	})
	return issues, err
}

func (p *Postgres) PublishPlaybook(ctx context.Context, u model.Principal, id string, rev playbook.Revision) (playbook.Record, []playbook.Issue, error) {
	var out playbook.Record
	issues := []playbook.Issue{}
	if !contract.ValidID(id) || !rev.Valid() {
		return out, issues, playbook.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, true, playbook.ErrPermission); err != nil {
			return err
		}
		if err := lockDecisionAutomation(ctx, tx, u.TenantID); err != nil {
			return err
		}
		var err error
		out, err = readPlaybook(tx.QueryRow(ctx, `SELECT `+playbookColumns+playbookHeaders+` WHERE h.tenant_id=$1 AND h.id=$2 FOR UPDATE OF h`, u.TenantID, id))
		if err != nil {
			return err
		}
		if out.Revision != rev.Revision || out.SHA256 != rev.SHA256 {
			return ErrConflict
		}
		if out.PublishedRevision == rev.Revision {
			return nil
		}
		issues, err = playbookIssues(ctx, tx, u.TenantID, out.Definition)
		if err != nil || len(issues) > 0 {
			return err
		}
		if err := tx.QueryRow(ctx, `UPDATE playbooks h SET published_revision=$3,publisher_id=u.id,publisher_revision=u.revision,
			published_at=clock_timestamp(),updated_at=clock_timestamp() FROM users u
			WHERE h.tenant_id=$1 AND h.id=$2 AND u.tenant_id=h.tenant_id AND u.id=$4 RETURNING h.updated_at`, u.TenantID, id, rev.Revision, u.ID).Scan(&out.UpdatedAt); err != nil {
			return err
		}
		if err := wakePlaybookRevision(ctx, tx, u.TenantID, id, out.PublishedRevision); err != nil {
			return err
		}
		out.PublishedRevision, out.PublishedSHA256 = rev.Revision, rev.SHA256
		return insertOperationAudit(ctx, tx, u, "playbook.publish", id, model.RequestMetadataFrom(ctx).RequestID)
	})
	return out, issues, err
}

func (p *Postgres) UnpublishPlaybook(ctx context.Context, u model.Principal, id string, rev playbook.Revision) (playbook.Record, error) {
	var out playbook.Record
	if !contract.ValidID(id) || !rev.Valid() {
		return out, playbook.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, true, playbook.ErrPermission); err != nil {
			return err
		}
		if err := lockDecisionAutomation(ctx, tx, u.TenantID); err != nil {
			return err
		}
		var err error
		out, err = readPlaybook(tx.QueryRow(ctx, `SELECT `+playbookColumns+playbookHeaders+` WHERE h.tenant_id=$1 AND h.id=$2 FOR UPDATE OF h`, u.TenantID, id))
		if err != nil || out.PublishedRevision == 0 {
			return err
		}
		if out.PublishedRevision != rev.Revision || out.PublishedSHA256 != rev.SHA256 {
			return ErrConflict
		}
		if err := tx.QueryRow(ctx, `UPDATE playbooks SET published_revision=0,publisher_id=NULL,publisher_revision=NULL,
			published_at=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 RETURNING updated_at`, u.TenantID, id).Scan(&out.UpdatedAt); err != nil {
			return err
		}
		if err := wakePlaybookRevision(ctx, tx, u.TenantID, id, out.PublishedRevision); err != nil {
			return err
		}
		out.PublishedRevision, out.PublishedSHA256 = 0, ""
		return insertOperationAudit(ctx, tx, u, "playbook.unpublish", id, model.RequestMetadataFrom(ctx).RequestID)
	})
	return out, err
}

func wakePlaybookRevision(ctx context.Context, tx pgx.Tx, tenant, id string, revision int64) error {
	if revision == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE playbook_runs SET due_at=clock_timestamp()
		WHERE tenant_id=$1 AND playbook_id=$2 AND revision=$3 AND due_at>now()`, tenant, id, revision)
	return err
}

func playbookIssues(ctx context.Context, tx pgx.Tx, tenant string, d playbook.Definition) ([]playbook.Issue, error) {
	issues := d.Issues()
	if len(issues) > 0 {
		return issues, nil
	}
	var provider *playbook.ModelBinding
	if d.Automation != nil {
		for _, step := range d.Steps {
			if step.Model != nil {
				provider = step.Model
				break
			}
		}
	}
	for i, s := range d.Steps {
		if s.Flow != nil && len(s.Flow.ApproverIDs) > 0 {
			var count int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE tenant_id=$1 AND id=ANY($2) AND active
				AND (role='admin' OR decision_policy_access)`, tenant, s.Flow.ApproverIDs).Scan(&count); err != nil {
				return nil, err
			}
			if count != len(s.Flow.ApproverIDs) {
				issues = append(issues, playbook.Issue{Step: i, Code: "approver_current"})
			}
		}
		if s.Flow != nil && len(s.Flow.ChannelIDs) > 0 {
			var count int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM notification_channels WHERE tenant_id=$1 AND id=ANY($2)
				AND enabled AND streams ? $3`, tenant, s.Flow.ChannelIDs, notify.ResponseStream).Scan(&count); err != nil {
				return nil, err
			}
			if count != len(s.Flow.ChannelIDs) {
				issues = append(issues, playbook.Issue{Step: i, Code: "channel_current"})
			}
		}
		var ok bool
		var err error
		var code string
		switch s.Kind {
		case "triage":
			provider = s.Model
			code = "model_current"
			err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM model_providers WHERE tenant_id=$1 AND id=$2 AND revision=$3 AND public->>'enabled'='true')`, tenant, provider.ID, provider.Revision).Scan(&ok)
		case "plugin":
			code = "plugin_current"
			ok, err = playbookPluginQualified(ctx, tx, tenant, *s.Plugin, *provider, d.Automation != nil)
		case "gateway":
			code = "gateway_current"
			var policy gatewayblock.Policy
			policy, err = gatewayPolicy(ctx, tx, tenant, s.Gateway.ID)
			ok = err == nil && policy.Revision == s.Gateway.Revision && policy.Definition.Enabled && policy.Definition.ValidUntil.After(time.Now()) && policy.Definition.Trigger == gatewayblock.Review && policy.Definition.FollowUp == nil
		default:
			continue
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if !ok {
			issues = append(issues, playbook.Issue{Step: i, Code: code})
		}
	}
	return issues, nil
}

func playbookPluginQualified(ctx context.Context, tx pgx.Tx, tenant string, b playbook.PluginBinding, provider playbook.ModelBinding, automatic bool) (bool, error) {
	policy, err := readDecisionPolicy(tx.QueryRow(ctx, `SELECT `+decisionPolicyColumns+` FROM decision_policies h JOIN decision_policy_revisions v
		ON (v.tenant_id,v.policy_id,v.revision)=(h.tenant_id,h.id,h.revision) WHERE h.tenant_id=$1 AND h.id=$2`, tenant, b.Policy.ID))
	if err != nil {
		return false, err
	}
	d := policy.Definition
	action, capability := "block_source", "block"
	if b.Isolates() {
		action, capability = decision.IsolateHost, "isolate"
	}
	allowed := d.Mode == "approval" && d.Level() == decision.Approval
	if automatic && d.Continuous != nil && d.Continuous.Automatic != nil {
		a := d.Continuous.Automatic
		allowed = d.Mode == "automatic" && a.SensorID == b.SensorID && a.RegistrationID == b.RegistrationID &&
			a.ConnectorID == b.ConnectorID && a.ConfigSHA256 == b.ConfigSHA256 && a.TTLSeconds == b.TTLSeconds
	}
	if !policy.Active || policy.Revision != b.Policy.Revision || !allowed || d.CandidateAction != action || d.Continuous == nil ||
		d.Continuous.ProviderID != provider.ID || d.Continuous.ProviderRevision != provider.Revision {
		return false, nil
	}
	if automatic {
		scope, err := responseDeviceScope(ctx, tx, tenant, b.SensorID, b.ConnectorID)
		if err != nil || scope == nil || scope.RegistrationID != b.RegistrationID || scope.ConfigSHA256 != b.ConfigSHA256 {
			return false, err
		}
	}
	var ok bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensors s CROSS JOIN LATERAL jsonb_to_recordset(COALESCE(s.health->'response_connectors','[]'))
		AS c(connector_id text,config_sha256 text,max_ttl_seconds int,capabilities jsonb) WHERE s.tenant_id=$1 AND s.id=$2 AND s.registration_id=$3 AND s.active
		AND c.connector_id=$4 AND c.config_sha256=$5 AND c.max_ttl_seconds>=$6 AND COALESCE(c.capabilities,'["block"]'::jsonb) ? $7)`,
		tenant, b.SensorID, b.RegistrationID, b.ConnectorID, b.ConfigSHA256, b.TTLSeconds, capability).Scan(&ok)
	return ok, err
}
