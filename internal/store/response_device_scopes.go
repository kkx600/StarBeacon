package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
)

func responseDeviceScope(ctx context.Context, tx pgx.Tx, tenant, sensor, connector string) (*responseapi.DeviceScopeRecord, error) {
	var record responseapi.DeviceScopeRecord
	record.SensorID, record.ConnectorID = sensor, connector
	err := tx.QueryRow(ctx, `SELECT registration_id,device_id,config_sha256,network_domain,observer_sensor_id,
		observer_registration_id,revision,updated_by FROM response_device_scopes
		WHERE tenant_id=$1 AND sensor_id=$2 AND connector_id=$3`, tenant, sensor, connector).
		Scan(&record.RegistrationID, &record.DeviceID, &record.ConfigSHA256, &record.NetworkDomain,
			&record.ObserverSensorID, &record.ObserverRegistrationID, &record.Revision, &record.UpdatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := record.DeviceScope.Validate(); err != nil {
		return nil, responseapi.ErrDeviceScope
	}
	return &record, nil
}

func (p *Postgres) ResponseDeviceScope(ctx context.Context, u model.Principal, sensor, connector string) (responseapi.DeviceScopeView, error) {
	out := responseapi.DeviceScopeView{Domains: []string{}}
	if !contract.ValidID(sensor) || !contract.ValidID(connector) {
		return out, responseapi.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := responseTaskActor(ctx, tx, u); err != nil {
			return err
		}
		var err error
		out.Item, err = responseDeviceScope(ctx, tx, u.TenantID, sensor, connector)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT data->>'network_domain' FROM inventory_objects
			WHERE tenant_id=$1 AND kind='networks' AND active AND data->>'network_domain'<>''
			ORDER BY 1 LIMIT 501`, u.TenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var domain string
			if err := rows.Scan(&domain); err != nil {
				return err
			}
			out.Domains = append(out.Domains, domain)
		}
		if len(out.Domains) > 500 {
			return responseapi.ErrQuota
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) ChangeResponseDeviceScope(ctx context.Context, u model.Principal, change responseapi.DeviceScopeChange) (responseapi.DeviceScopeRecord, error) {
	var out responseapi.DeviceScopeRecord
	if change.DeviceScope.Validate() != nil || change.ExpectedRevision < 0 || change.ExpectedRevision >= 1000000 {
		return out, responseapi.ErrInput
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := responseTaskActor(ctx, tx, u); err != nil {
			return err
		}
		if err := lockDecisionAutomation(ctx, tx, u.TenantID); err != nil {
			return err
		}
		if err := lockInventoryAddresses(ctx, tx, u.TenantID); err != nil {
			return err
		}
		prior, err := responseDeviceScope(ctx, tx, u.TenantID, change.SensorID, change.ConnectorID)
		if err != nil {
			return err
		}
		var revision int64
		if prior != nil {
			revision = prior.Revision
			if revision == change.ExpectedRevision+1 && prior.DeviceScope == change.DeviceScope && prior.UpdatedBy == u.ID {
				out = *prior
				return nil
			}
		}
		if revision != change.ExpectedRevision {
			return ErrConflict
		}
		var raw []byte
		err = tx.QueryRow(ctx, `SELECT health FROM sensors WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 AND active FOR SHARE`,
			u.TenantID, change.SensorID, change.RegistrationID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return responseapi.ErrDeviceScope
		}
		if err != nil {
			return err
		}
		var health model.HostHealth
		if json.Unmarshal(raw, &health) != nil {
			return responseapi.ErrDeviceScope
		}
		count := 0
		for _, device := range health.ResponseConnectors {
			if device.ConnectorID == change.ConnectorID && device.DeviceID == change.DeviceID && device.ConfigSHA256 == change.ConfigSHA256 {
				count++
			}
		}
		if count != 1 {
			return responseapi.ErrDeviceScope
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensors WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 AND active)
			AND EXISTS(SELECT 1 FROM inventory_objects WHERE tenant_id=$1 AND kind='networks' AND active AND data->>'network_domain'=$4)`,
			u.TenantID, change.ObserverSensorID, change.ObserverRegistrationID, change.NetworkDomain).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return responseapi.ErrDeviceScope
		}
		out = responseapi.DeviceScopeRecord{DeviceScope: change.DeviceScope, Revision: revision + 1, UpdatedBy: u.ID}
		if _, err := tx.Exec(ctx, `INSERT INTO response_device_scopes(tenant_id,sensor_id,connector_id,revision,
			registration_id,device_id,config_sha256,network_domain,observer_sensor_id,observer_registration_id,updated_by)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			ON CONFLICT(tenant_id,sensor_id,connector_id) DO UPDATE SET
			revision=EXCLUDED.revision,registration_id=EXCLUDED.registration_id,device_id=EXCLUDED.device_id,
			config_sha256=EXCLUDED.config_sha256,network_domain=EXCLUDED.network_domain,observer_sensor_id=EXCLUDED.observer_sensor_id,
			observer_registration_id=EXCLUDED.observer_registration_id,updated_by=EXCLUDED.updated_by`,
			u.TenantID, out.SensorID, out.ConnectorID, out.Revision, out.RegistrationID, out.DeviceID,
			out.ConfigSHA256, out.NetworkDomain, out.ObserverSensorID, out.ObserverRegistrationID, u.ID); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "response.device_scope.change", out.SensorID+"/"+out.ConnectorID, model.RequestMetadataFrom(ctx).RequestID)
	})
	return out, err
}

// 已登记范围只允许冻结的执行探针、设备和观测身份。原有租约的解除仍核对原任务。
func checkDeviceObserver(ctx context.Context, tx pgx.Tx, tenant, sensor, connector, observer, registration string) error {
	scope, err := responseDeviceScope(ctx, tx, tenant, sensor, connector)
	if err != nil || scope == nil {
		return err
	}
	if scope.ObserverSensorID != observer || scope.ObserverRegistrationID != registration {
		return responseapi.ErrDeviceScope
	}
	var current bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensors WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 AND active)`,
		tenant, observer, registration).Scan(&current); err != nil {
		return err
	}
	if !current {
		return responseapi.ErrDeviceScope
	}
	return nil
}

func checkDeviceTargetScope(ctx context.Context, tx pgx.Tx, tenant, sensor, registration string, action responseapi.Action) error {
	scope, err := responseDeviceScope(ctx, tx, tenant, sensor, action.ConnectorID)
	if err != nil || scope == nil {
		return err
	}
	if scope.RegistrationID != registration || scope.ConfigSHA256 != action.ConfigSHA256 || scope.DeviceID != action.DeviceID {
		return responseapi.ErrDeviceScope
	}
	var valid bool
	if action.Host != nil {
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM inventory_objects WHERE tenant_id=$1 AND kind='assets'
			AND id=$2 AND revision=$3 AND active AND data->>'network_domain'=$4)`,
			tenant, action.Host.AssetID, action.Host.AssetRevision, scope.NetworkDomain).Scan(&valid)
	} else {
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM inventory_objects n WHERE n.tenant_id=$1 AND n.kind='networks'
			AND n.active AND n.data->>'network_domain'=$2 AND n.data->>'purpose'<>'excluded' AND $3::text::inet <<= (n.data->>'prefix')::cidr)
			AND NOT EXISTS(SELECT 1 FROM inventory_objects n WHERE n.tenant_id=$1 AND n.kind='networks'
			AND n.active AND n.data->>'network_domain'=$2 AND n.data->>'purpose'='excluded' AND $3::text::inet <<= (n.data->>'prefix')::cidr)`,
			tenant, scope.NetworkDomain, action.TargetIP).Scan(&valid)
	}
	if err == nil && !valid {
		return responseapi.ErrDeviceScope
	}
	return err
}
