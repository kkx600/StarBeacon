package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/model"
)

var ErrPostmortemState = errors.New("仅当前已结案的修订可提交或审核复盘")
var ErrPostmortemReviewer = errors.New("脱敏知识须由草稿作者以外的授权账号审核")

func readPostmortem(ctx context.Context, tx pgx.Tx, tenant, id string) (incident.Postmortem, error) {
	var record incident.Postmortem
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT record FROM incident_postmortems WHERE tenant_id=$1 AND incident_id=$2 ORDER BY revision DESC LIMIT 1`, tenant, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return record, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &record)
	}
	return record, err
}

func (p *Postgres) IncidentPostmortem(ctx context.Context, user model.Principal, id string) (incident.Postmortem, error) {
	var result incident.Postmortem
	if !incidentPrincipal(user) || !contract.ValidID(id) {
		return result, incident.ErrInput
	}
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		var visible bool
		if err := tx.QueryRow(ctx, `SELECT true FROM incidents WHERE tenant_id=$1 AND id=$2
			AND (state<>'closed' OR expires_at>now())`, user.TenantID, id).Scan(&visible); err != nil {
			return err
		}
		var err error
		result, err = readPostmortem(ctx, tx, user.TenantID, id)
		return err
	})
	return result, err
}

func (p *Postgres) SaveIncidentPostmortem(ctx context.Context, user model.Principal, id, key string, input incident.PostmortemInput, requestID string) (incident.Postmortem, error) {
	var result incident.Postmortem
	if !incidentPrincipal(user) || !contract.ValidID(id) || !contract.ValidID(key) || input.Validate() != nil {
		return result, incident.ErrInput
	}
	body, _ := json.Marshal(input)
	hash := Hash(string(body))
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, user.TenantID+"/incidents"); err != nil {
			return err
		}
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		var sourceRevision int64
		var state string
		if err := tx.QueryRow(ctx, `SELECT revision,state FROM incidents WHERE tenant_id=$1 AND id=$2
			AND (state<>'closed' OR expires_at>now()) FOR UPDATE`, user.TenantID, id).Scan(&sourceRevision, &state); err != nil {
			return err
		}
		var previous string
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT request_hash,record FROM incident_postmortems WHERE tenant_id=$1 AND incident_id=$2 AND actor_id=$3 AND key_hash=$4`,
			user.TenantID, id, user.ID, Hash(key)).Scan(&previous, &raw)
		if err == nil {
			if previous != hash {
				return ErrConflict
			}
			return json.Unmarshal(raw, &result)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if state != "closed" {
			return ErrPostmortemState
		}
		current, err := readPostmortem(ctx, tx, user.TenantID, id)
		if err != nil {
			return err
		}
		if current.Revision != input.Revision {
			return ErrConflict
		}
		result, err = advancePostmortem(current, input, user.ID, sourceRevision)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&result.RecordedAt); err != nil {
			return err
		}
		raw, _ = json.Marshal(result)
		if _, err := tx.Exec(ctx, `INSERT INTO incident_postmortems(tenant_id,incident_id,revision,state,actor_id,lesson_id,created_at,request_hash,key_hash,record)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, user.TenantID, id, result.Revision, result.State, user.ID, result.ID,
			result.RecordedAt, hash, Hash(key), raw); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, user, "incidents.postmortem."+input.Action, id, requestID)
	})
	return result, err
}

func advancePostmortem(current incident.Postmortem, input incident.PostmortemInput, actor string, sourceRevision int64) (incident.Postmortem, error) {
	sameSource := current.SourceRevision == sourceRevision
	result := current
	result.Revision++
	result.ActorID, result.Comment = actor, input.Comment
	switch input.Action {
	case "save":
		if sameSource && (current.State == "pending" || current.State == "approved") {
			return incident.Postmortem{}, ErrPostmortemState
		}
		if !sameSource {
			result.ID = RandomID("lesson_")
		}
		result.AuthorID, result.SourceRevision, result.State, result.Content = actor, sourceRevision, "draft", *input.Content
	case "submit":
		if !sameSource || current.State != "draft" || current.AuthorID != actor || current.Content.Validate() != nil {
			return incident.Postmortem{}, ErrPostmortemState
		}
		result.State = "pending"
	case "approve", "reject":
		if !sameSource || current.State != "pending" || current.Content.Validate() != nil {
			return incident.Postmortem{}, ErrPostmortemState
		}
		if current.AuthorID == actor {
			return incident.Postmortem{}, ErrPostmortemReviewer
		}
		result.State = "rejected"
		if input.Action == "approve" {
			result.State = "approved"
		}
	}
	return result, nil
}

func (p *Postgres) IncidentKnowledge(ctx context.Context, user model.Principal, before string, limit int) (incident.KnowledgePage, error) {
	page := incident.KnowledgePage{Items: []incident.PublishedLesson{}}
	if !incidentPrincipal(user) || !contract.ValidListLimit(limit) || (before != "" && !contract.ValidID(before)) {
		return page, incident.ErrInput
	}
	err := p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := incidentActor(ctx, tx, user); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT p.lesson_id,p.created_at,p.record->'content'
			FROM incident_postmortems p JOIN incidents i ON i.tenant_id=$1 AND i.id=p.incident_id
			WHERE p.tenant_id=$1 AND p.state='approved' AND i.state='closed' AND i.expires_at>now()
			AND p.record->>'source_revision'=i.revision::text AND p.lesson_id>$2 ORDER BY p.lesson_id LIMIT $3`, user.TenantID, before, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			var lesson incident.PublishedLesson
			if err := rows.Scan(&lesson.ID, &lesson.PublishedAt, &raw); err != nil {
				return err
			}
			if json.Unmarshal(raw, &lesson.Content) != nil || lesson.Content.Validate() != nil || !contract.ValidID(lesson.ID) {
				return incident.ErrInput
			}
			page.Items = append(page.Items, lesson)
		}
		if len(page.Items) > limit {
			page.Items = page.Items[:limit]
			page.Next = page.Items[limit-1].ID
		}
		return rows.Err()
	})
	return page, err
}
