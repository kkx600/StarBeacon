package store

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
)

type GovernanceService struct {
	ID        string                        `json:"id"`
	Name      string                        `json:"name"`
	Kind      string                        `json:"kind"`
	Scopes    []string                      `json:"scopes"`
	Connector *governance.ConnectorIdentity `json:"connector,omitempty"`
	Revision  int64                         `json:"revision"`
	ExpiresAt time.Time                     `json:"expires_at"`
	RevokedAt *time.Time                    `json:"revoked_at,omitempty"`
}

type ServiceReceipt struct {
	Service GovernanceService `json:"service"`
	Token   string            `json:"token,omitempty"`
}

const serviceColumns = "id,name,kind,scopes,connector,revision,expires_at,revoked_at"

func readService(row pgx.Row) (GovernanceService, error) {
	var result GovernanceService
	err := row.Scan(&result.ID, &result.Name, &result.Kind, &result.Scopes, &result.Connector, &result.Revision, &result.ExpiresAt, &result.RevokedAt)
	return result, err
}

func (p *Postgres) GovernanceServices(ctx context.Context, actor model.Principal) ([]GovernanceService, error) {
	result := []GovernanceService{}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+serviceColumns+` FROM governance_services WHERE tenant_id=$1
		 ORDER BY (revoked_at IS NULL AND expires_at>now()) DESC,updated_at DESC,id LIMIT 100`, actor.TenantID)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (GovernanceService, error) { return readService(r) })
		return err
	})
	return result, err
}

func boundConnectorObservation(ctx context.Context, tx pgx.Tx, tenant string, binding governance.ConnectorIdentity) (responseapi.Health, error) {
	var v responseapi.Health
	var data []byte
	err := tx.QueryRow(ctx, `SELECT c.value FROM sensors s CROSS JOIN LATERAL jsonb_array_elements(
	 CASE WHEN jsonb_typeof(s.health->'response_connectors')='array' THEN s.health->'response_connectors' ELSE '[]'::jsonb END) c(value)
	 WHERE s.tenant_id=$1 AND s.id=$2 AND s.registration_id=$3 AND s.active AND c.value->>'connector_id'=$4 AND c.value->>'device_id'=$5`,
		tenant, binding.SensorID, binding.RegistrationID, binding.ConnectorID, binding.DeviceID).Scan(&data)
	if err == nil {
		err = json.Unmarshal(data, &v)
	}
	return v, err
}

func serviceToken(tenant, id string) string { return "sbk1." + tenant + "." + id + "." + Token() }

func (p *Postgres) CreateGovernanceService(ctx context.Context, actor model.Principal, input governance.ServiceCreate) (ServiceReceipt, error) {
	var out ServiceReceipt
	if err := input.Validate(); err != nil {
		return out, err
	}
	id := RandomID("service_")
	token := serviceToken(actor.TenantID, id)
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, actor.TenantID+"/service-identities"); err != nil {
			return err
		}
		if input.Connector != nil {
			if _, err := boundConnectorObservation(ctx, tx, actor.TenantID, *input.Connector); err != nil {
				return err
			}
		}
		var err error
		out.Service, err = readService(tx.QueryRow(ctx, `INSERT INTO governance_services(tenant_id,id,name,kind,scopes,connector,token_hash,expires_at)
		 SELECT $1,$2,$3,$4,$5,$6,$7,now()+make_interval(days=>$8)
		 WHERE (SELECT count(*) FROM governance_services WHERE tenant_id=$1 AND revoked_at IS NULL AND expires_at>now())<100
		 RETURNING `+serviceColumns, actor.TenantID, id, input.Name, input.Kind, input.Scopes, input.Connector, Hash(token), input.Days))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, actor, "governance.service.create", id, model.RequestMetadataFrom(ctx).RequestID)
	})
	if err == nil {
		out.Token = token
	}
	return out, err
}

func (p *Postgres) ChangeGovernanceService(ctx context.Context, actor model.Principal, id string, expected int64, action string, days int) (ServiceReceipt, error) {
	var out ServiceReceipt
	if !contract.ValidID(id) || expected < 1 || action != "rotate" && action != "revoke" ||
		action == "rotate" && !governance.ValidServiceDays(days) || action == "revoke" && days != 0 {
		return out, governance.ErrInput
	}
	token := ""
	if action == "rotate" {
		token = serviceToken(actor.TenantID, id)
	}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, governance.ErrDenied); err != nil {
			return err
		}
		var err error
		out.Service, err = readService(tx.QueryRow(ctx, `UPDATE governance_services
		 SET token_hash=CASE WHEN $4='rotate' THEN $5 ELSE token_hash END,
		 expires_at=CASE WHEN $4='rotate' THEN now()+make_interval(days=>$6) ELSE expires_at END,
		 revoked_at=CASE WHEN $4='revoke' THEN now() ELSE NULL END,revision=revision+1,updated_at=now()
		 WHERE tenant_id=$1 AND id=$2 AND revision=$3 AND revoked_at IS NULL RETURNING `+serviceColumns,
			actor.TenantID, id, expected, action, Hash(token), days))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if action == "rotate" && out.Service.Connector != nil {
			if _, err = boundConnectorObservation(ctx, tx, actor.TenantID, *out.Service.Connector); err != nil {
				return err
			}
		}
		return insertOperationAudit(ctx, tx, actor, "governance.service."+action, id, model.RequestMetadataFrom(ctx).RequestID)
	})
	if err == nil {
		out.Token = token
	}
	return out, err
}

type ServiceAccess struct {
	Tenant      string
	Service     GovernanceService
	Observation *responseapi.Health
}

var serviceSecret = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (p *Postgres) AuthorizeService(ctx context.Context, token, permission string) (ServiceAccess, error) {
	var access ServiceAccess
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[0] != "sbk1" || !contract.ValidID(parts[1]) || !contract.ValidID(parts[2]) || !serviceSecret.MatchString(parts[3]) {
		return access, governance.ErrDenied
	}
	access.Tenant = parts[1]
	err := p.TenantTx(ctx, access.Tenant, func(tx pgx.Tx) error {
		var err error
		access.Service, err = readService(tx.QueryRow(ctx, `SELECT `+serviceColumns+` FROM governance_services
		 WHERE tenant_id=$1 AND id=$2 AND token_hash=$3 AND expires_at>now() AND revoked_at IS NULL
		 AND EXISTS(SELECT 1 FROM tenants WHERE id=$1 AND active)`, access.Tenant, parts[2], Hash(token)))
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !slices.Contains(access.Service.Scopes, permission) {
			return governance.ErrDenied
		}
		if err != nil {
			return err
		}
		if permission == governance.ServiceConnector {
			if access.Service.Connector == nil {
				return governance.ErrDenied
			}
			value, err := boundConnectorObservation(ctx, tx, access.Tenant, *access.Service.Connector)
			if errors.Is(err, pgx.ErrNoRows) {
				return governance.ErrDenied
			}
			if err != nil {
				return err
			}
			access.Observation = &value
		}
		request := model.RequestMetadataFrom(ctx).RequestID
		identity := model.Principal{TenantID: access.Tenant, ID: access.Service.ID}
		return insertOperationAudit(ctx, tx, identity, "governance.service.use."+permission, request, request)
	})
	return access, err
}
