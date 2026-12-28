package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/rulesync"
	"github.com/kkx600/StarBeacon/internal/secrets"
)

var ErrRuleReleaseTargets = errors.New("当前租户没有启用的采集器")

type RuleReleaseRequest struct {
	Quality          *rulesync.QualityPolicy `json:"quality,omitempty"`
	PackageID        string                  `json:"package_id"`
	PackageRevision  int64                   `json:"package_revision"`
	PositiveSampleID string                  `json:"positive_sample_id"`
	NegativeSampleID string                  `json:"negative_sample_id"`
}

func (r RuleReleaseRequest) Valid() bool {
	return (r.Quality == nil || r.Quality.Valid()) && contract.ValidID(r.PackageID) && r.PackageRevision > 0 && r.PackageRevision <= rulesync.MaxRevision &&
		contract.ValidID(r.PositiveSampleID) && contract.ValidID(r.NegativeSampleID) && r.PositiveSampleID != r.NegativeSampleID
}

type RuleRelease struct {
	RuleReleaseRequest
	ID                string     `json:"id"`
	CreatedBy         string     `json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	NextExpiry        *time.Time `json:"next_expiry,omitempty"`
	PreviousReleaseID string     `json:"previous_release_id,omitempty"`
	SupersededAt      *time.Time `json:"superseded_at,omitempty"`
	Targets           int        `json:"targets"`
}

type RuleReleasePage struct {
	Items      []RuleRelease `json:"items"`
	NextCursor string        `json:"next_cursor"`
}

type RuleReleaseDeployment struct {
	Quality        *rulesync.QualityObservation `json:"quality,omitempty"`
	SensorID       string                       `json:"sensor_id"`
	Name           string                       `json:"name"`
	RegistrationID string                       `json:"registration_id"`
	NetworkDomain  string                       `json:"network_domain"`
	SHA256         string                       `json:"sha256"`
	State          string                       `json:"state"`
	Code           string                       `json:"code"`
	Tasks          [4]string                    `json:"tasks"`
	LastVerified   *RuleVersion                 `json:"last_verified,omitempty"`
	Current        bool                         `json:"current"`
}

type RuleReleaseDeployments struct {
	Release    RuleRelease             `json:"release"`
	Items      []RuleReleaseDeployment `json:"items"`
	NextCursor string                  `json:"next_cursor"`
}

const releaseColumns = `r.id,r.package_id,r.package_revision,r.positive_sample_id,r.negative_sample_id,r.created_by,r.created_at,
 r.next_expiry,COALESCE(r.previous_release_id,''),r.superseded_at,r.quality,
 (SELECT count(*) FROM rule_sync_plans p WHERE p.tenant_id=r.tenant_id AND p.release_id=r.id)`

func scanRuleRelease(row pgx.Row) (r RuleRelease, err error) {
	err = row.Scan(&r.ID, &r.PackageID, &r.PackageRevision, &r.PositiveSampleID, &r.NegativeSampleID, &r.CreatedBy,
		&r.CreatedAt, &r.NextExpiry, &r.PreviousReleaseID, &r.SupersededAt, &r.Quality, &r.Targets)
	return r, err
}

func (p *Postgres) RuleReleases(ctx context.Context, u model.Principal, cursor string, limit int) (out RuleReleasePage, err error) {
	out.Items = []RuleRelease{}
	if !contract.ValidListLimit(limit) || cursor != "" && !contract.ValidID(cursor) {
		return out, rulesync.ErrInput
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+releaseColumns+` FROM rule_releases r WHERE r.tenant_id=$1 AND
		 (r.superseded_at IS NULL OR r.expires_at>now()) AND ($2='' OR (r.created_at,r.id)<(
		  SELECT c.created_at,c.id FROM rule_releases c WHERE c.tenant_id=$1 AND c.id=$2))
		 ORDER BY r.created_at DESC,r.id DESC LIMIT $3`, u.TenantID, cursor, limit+1)
		if err != nil {
			return err
		}
		out.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (RuleRelease, error) { return scanRuleRelease(row) })
		if err == nil && len(out.Items) > limit {
			out.Items, out.NextCursor = out.Items[:limit], out.Items[limit-1].ID
		}
		return err
	})
	return out, err
}

func (p *Postgres) RuleReleaseDeployments(ctx context.Context, u model.Principal, id, cursor string, limit int) (out RuleReleaseDeployments, err error) {
	out.Items = []RuleReleaseDeployment{}
	if !contract.ValidID(id) || !contract.ValidListLimit(limit) || cursor != "" && !contract.ValidID(cursor) {
		return out, rulesync.ErrInput
	}
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		out.Release, err = scanRuleRelease(tx.QueryRow(ctx, `SELECT `+releaseColumns+` FROM rule_releases r WHERE r.tenant_id=$1 AND r.id=$2
		 AND (r.superseded_at IS NULL OR r.expires_at>now())`, u.TenantID, id))
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT p.sensor_id,s.name,p.registration_id,p.release_domain,a.sha256,
		 COALESCE(rr.state,CASE WHEN p.enabled THEN 'pending' ELSE 'paused' END),COALESCE(rr.code,''),
		 COALESCE(rr.tasks,'["","","",""]'::jsonb),last_verified.rule_version,rr.quality,
		 s.health, s.active AND s.registration_id=p.registration_id AND NOT EXISTS(
		   SELECT 1 FROM sensor_tasks newer WHERE newer.tenant_id=p.tenant_id AND newer.sensor_id=p.sensor_id
		   AND newer.registration_id=p.registration_id AND newer.kind='rules.apply' AND newer.delivery_count>0
		   AND (newer.created_at,newer.id)>(last_verified.created_at,last_verified.id))
		 FROM rule_sync_plans p JOIN sensors s ON s.tenant_id=p.tenant_id AND s.id=p.sensor_id
		 JOIN rule_release_artifacts a ON a.tenant_id=p.tenant_id AND a.release_id=p.release_id AND a.network_domain=p.release_domain
		 LEFT JOIN rule_sync_runs rr ON rr.tenant_id=p.tenant_id AND rr.plan_id=p.id AND rr.plan_revision=p.revision
		 LEFT JOIN LATERAL (SELECT t.rule_version,t.created_at,t.id FROM sensor_tasks t
		   WHERE t.tenant_id=p.tenant_id AND t.sensor_id=p.sensor_id AND t.registration_id=p.registration_id
		   AND t.kind='rules.apply' AND t.rule_version IS NOT NULL AND t.retain_until>now()
		   ORDER BY t.created_at DESC,t.id DESC LIMIT 1) last_verified ON true
		 WHERE p.tenant_id=$1 AND p.release_id=$2 AND p.sensor_id>$3 ORDER BY p.sensor_id LIMIT $4`, u.TenantID, id, cursor, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row RuleReleaseDeployment
			var version, health []byte
			var latest bool
			if err := rows.Scan(&row.SensorID, &row.Name, &row.RegistrationID, &row.NetworkDomain, &row.SHA256, &row.State, &row.Code, &row.Tasks, &version, &row.Quality, &health, &latest); err != nil {
				return err
			}
			row.readVersion(version, health, latest, time.Now().UTC())
			out.Items = append(out.Items, row)
		}
		if len(out.Items) > limit {
			out.Items, out.NextCursor = out.Items[:limit], out.Items[limit-1].SensorID
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) CreateRuleRelease(ctx context.Context, u model.Principal, input RuleReleaseRequest, key, request string) (out RuleRelease, err error) {
	if !input.Valid() || !contract.ValidID(key) {
		return out, rulesync.ErrInput
	}
	payload, _ := json.Marshal(input)
	digest := control.Digest(append([]byte(u.ID+"\x00"), payload...))
	key = "request_" + key
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, u); err != nil {
			return err
		}
		if err := lockRuleReleases(ctx, tx, u.TenantID); err != nil {
			return err
		}
		var prior, hash string
		err := tx.QueryRow(ctx, `SELECT id,request_sha256 FROM rule_releases WHERE tenant_id=$1 AND request_key=$2`, u.TenantID, key).Scan(&prior, &hash)
		if err == nil {
			if hash != digest {
				return ErrConflict
			}
			out, err = scanRuleRelease(tx.QueryRow(ctx, `SELECT `+releaseColumns+` FROM rule_releases r WHERE r.tenant_id=$1 AND r.id=$2`, u.TenantID, prior))
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := verifyRuleSyncSamples(ctx, tx, u.TenantID, input.PositiveSampleID, input.NegativeSampleID); err != nil {
			return err
		}
		out, err = writeRuleRelease(ctx, tx, p.RuleVault, u, input, key, digest, "", request)
		return err
	})
	return out, err
}

func lockRuleReleases(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, tenant+"/rule-releases")
	return err
}

func verifyRuleSyncSamples(ctx context.Context, tx pgx.Tx, tenant, positive, negative string) error {
	var first, second string
	err := tx.QueryRow(ctx, `SELECT a.sha256,b.sha256 FROM replay_samples a JOIN replay_samples b ON b.tenant_id=a.tenant_id
	 WHERE a.tenant_id=$1 AND a.id=$2 AND b.id=$3 AND a.state='ready' AND b.state='ready'
	 AND a.expires_at>now()+interval '31 minutes' AND b.expires_at>now()+interval '31 minutes' FOR SHARE OF a,b`,
		tenant, positive, negative).Scan(&first, &second)
	if err == nil && first == second {
		return rulesync.ErrInput
	}
	return err
}

type ruleReleaseTarget struct {
	Sensor, Registration, Domain string
}

// 已验证且启用的 EVE 来源提供检测网络域。多域共用同一引擎时下发基础规则。
const uniqueRuleNetworkDomain = `COALESCE((SELECT CASE WHEN count(DISTINCT i.network_domain)=1 THEN min(i.network_domain) END
 FROM ingest_sources i WHERE i.tenant_id=s.tenant_id AND i.sensor_id=s.id AND i.registration_id=s.registration_id
 AND i.kind='eve' AND i.verified_at IS NOT NULL AND i.state='active'),'')`

func ruleReleaseTargets(ctx context.Context, tx pgx.Tx, tenant, prior string) ([]ruleReleaseTarget, error) {
	rows, err := tx.Query(ctx, `SELECT s.id,s.registration_id,CASE WHEN $2='' THEN `+uniqueRuleNetworkDomain+` ELSE p.release_domain END
	 FROM sensors s LEFT JOIN rule_sync_plans p ON p.tenant_id=s.tenant_id AND p.release_id=$2
	 AND p.sensor_id=s.id AND p.registration_id=s.registration_id
	 WHERE s.tenant_id=$1 AND s.active AND ($2='' OR p.id IS NOT NULL) ORDER BY s.id`, tenant, prior)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (out ruleReleaseTarget, err error) {
		err = row.Scan(&out.Sensor, &out.Registration, &out.Domain)
		return out, err
	})
}

func writeRuleRelease(ctx context.Context, tx pgx.Tx, vault *secrets.Vault, actor model.Principal, input RuleReleaseRequest, key, digest, prior, request string) (out RuleRelease, err error) {
	tenant := actor.TenantID
	var body, sha, engine string
	if err := tx.QueryRow(ctx, `SELECT rules_text,sha256,engine_version FROM rule_packages WHERE tenant_id=$1 AND id=$2 AND revision=$3`,
		tenant, input.PackageID, input.PackageRevision).Scan(&body, &sha, &engine); err != nil {
		return out, err
	}
	body, builtin, err := openRuleText(ctx, tx, vault, tenant, sha, body)
	if err != nil {
		return out, err
	}
	base, policy, err := rulepolicy.Split(body)
	if err != nil {
		return out, err
	}
	targets, err := ruleReleaseTargets(ctx, tx, tenant, prior)
	if err != nil {
		return out, err
	}
	if len(targets) == 0 && prior == "" {
		return out, ErrRuleReleaseTargets
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, err
	}
	artifacts := map[string]control.RulePackage{}
	for i, target := range targets {
		if !policy.Scoped() {
			target.Domain = ""
			targets[i] = target
		}
		if _, exists := artifacts[target.Domain]; exists {
			continue
		}
		text, expiry, err := policy.Target(base, target.Domain, now)
		if err != nil {
			return out, err
		}
		artifact := control.RulePackage{PackageID: input.PackageID, Revision: input.PackageRevision, EngineVersion: engine,
			Text: text, SHA256: control.Digest([]byte(text))}
		if len(text) > control.MaxRuleText {
			return out, rulepolicy.ErrPolicy
		}
		if _, err := control.RulePayload(artifact); err != nil {
			return out, rulepolicy.ErrPolicy
		}
		artifacts[target.Domain] = artifact
		if expiry != nil && (out.NextExpiry == nil || expiry.Before(*out.NextExpiry)) {
			out.NextExpiry = expiry
		}
	}
	if _, err := tx.Exec(ctx, `WITH superseded AS (
	 UPDATE rule_releases SET superseded_at=clock_timestamp() WHERE tenant_id=$1 AND superseded_at IS NULL RETURNING id),
	 stopped AS (
	 UPDATE rule_sync_plans p SET enabled=false,spec=jsonb_set(p.spec,'{enabled}','false'),next_at=clock_timestamp()
	 FROM superseded WHERE p.tenant_id=$1 AND p.release_id=superseded.id AND p.enabled RETURNING p.id)
	 UPDATE sensor_tasks t SET state='cancelled',updated_at=clock_timestamp()
	 FROM stopped JOIN rule_sync_runs r ON r.tenant_id=$1 AND r.plan_id=stopped.id AND r.finished_at IS NULL
	 WHERE t.tenant_id=$1 AND (t.id=r.tasks->>r.stage OR t.id=r.quality->>'rollback_task_id') AND t.state='queued' AND t.delivery_count=0`, tenant); err != nil {
		return out, err
	}
	out.RuleReleaseRequest, out.ID, out.CreatedBy, out.PreviousReleaseID, out.Targets = input, RandomID("release_"), actor.ID, prior, len(targets)
	if err := tx.QueryRow(ctx, `INSERT INTO rule_releases(tenant_id,id,package_id,package_revision,request_key,request_sha256,
	 created_by,positive_sample_id,negative_sample_id,next_expiry,previous_release_id,quality,expires_at)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''),$12,now()+make_interval(days=>COALESCE((
	 SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180))) RETURNING created_at`,
		tenant, out.ID, input.PackageID, input.PackageRevision, key, digest, actor.ID, input.PositiveSampleID, input.NegativeSampleID,
		out.NextExpiry, prior, input.Quality).Scan(&out.CreatedAt); err != nil {
		return out, err
	}
	for domain, artifact := range artifacts {
		stored := artifact.Text
		if builtin {
			if err := sealRuleText(ctx, tx, vault, tenant, artifact.SHA256, artifact.Text); err != nil {
				return out, err
			}
			stored = ""
		}
		if _, err := tx.Exec(ctx, `INSERT INTO rule_release_artifacts(tenant_id,release_id,network_domain,rules_text,sha256)
		 VALUES($1,$2,$3,$4,$5)`, tenant, out.ID, domain, stored, artifact.SHA256); err != nil {
			return out, err
		}
	}
	if err := pruneSealedRules(ctx, tx, tenant); err != nil {
		return out, err
	}
	if len(targets) > 0 {
		batch := &pgx.Batch{}
		for _, target := range targets {
			spec := rulesync.Spec{Name: "同步全部采集器", Enabled: true, SensorID: target.Sensor, RegistrationID: target.Registration,
				PackageID: input.PackageID, PackageRevision: input.PackageRevision, PositiveSampleID: input.PositiveSampleID,
				NegativeSampleID: input.NegativeSampleID, IntervalSeconds: 30}
			if err := spec.Validate(); err != nil {
				return out, err
			}
			batch.Queue(`INSERT INTO rule_sync_plans(tenant_id,id,sensor_id,registration_id,revision,created_by,spec,enabled,release_id,release_domain)
			 VALUES($1,$2,$3,$4,1,$5,$6,true,$7,$8)`, tenant, RandomID("sync_"), target.Sensor, target.Registration, actor.ID, spec, out.ID, target.Domain)
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return out, err
		}
	}
	action := "rules.release.create"
	if prior != "" {
		action = "rules.release.expire_exceptions"
	}
	return out, insertOperationAudit(ctx, tx, actor, action, out.ID, request)
}

func (p *Postgres) SweepRuleReleaseExpiry(ctx context.Context, tenant string) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `SELECT id FROM rule_releases WHERE tenant_id=$1 AND superseded_at IS NULL AND next_expiry<=now()`, tenant).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := lockRuleReleases(ctx, tx, tenant); err != nil {
			return err
		}
		prior, err := scanRuleRelease(tx.QueryRow(ctx, `SELECT `+releaseColumns+` FROM rule_releases r WHERE r.tenant_id=$1 AND r.id=$2
		 AND r.superseded_at IS NULL AND r.next_expiry<=now()`, tenant, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		key := "expiry_" + prior.ID
		actor := model.Principal{TenantID: tenant, ID: prior.CreatedBy, Role: "admin"}
		_, err = writeRuleRelease(ctx, tx, p.RuleVault, actor, prior.RuleReleaseRequest, key, control.Digest([]byte(key)), prior.ID, key)
		return err
	})
}
