package store

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/rollout"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/transport"
)

const (
	// executorGrace 是当前执行采集器不能执行多久后换台，避免短暂抖动来回切换。
	executorGrace = time.Minute
	// executorFence 是已投递任务到期后再等待的时间。任务到期后采集器不再写设备，余量覆盖两端时钟偏差和正在进行的请求。
	executorFence = 45 * time.Second
	// deviceSyncInterval 是同一采集器两次同步之间的最短间隔，等待心跳反映结果。
	deviceSyncInterval = 20 * time.Second
	executorOnline     = 35 * time.Second
)

var (
	// ErrDeviceBusy 表示设备还有生效中的处置，改动会失去对它的控制。
	ErrDeviceBusy = errors.New("设备还有生效中的处置，请先解除或等待到期")
	// ErrExecutorBusy 表示当前执行采集器手里还有没有结束的任务。
	ErrExecutorBusy = errors.New("当前执行采集器还有没有结束的任务，请等待约两分钟后再切换")
)

// ResponseDeviceProblem 说明设备配置中需要修改的内容。
type ResponseDeviceProblem string

func (p ResponseDeviceProblem) Error() string { return string(p) }

type ResponseExecutor struct {
	SensorID   string `json:"sensor_id"`
	SensorName string `json:"sensor_name"`
	// State 为 ready、pending、unavailable、plugin_missing、unsupported、offline 或 disabled。
	State string `json:"state"`
	// Error 是最近一次同步没有成功的原因。
	Error  string `json:"error"`
	Active bool   `json:"active"`
}

type ResponseDevice struct {
	ID           string                    `json:"id"`
	Revision     int64                     `json:"revision"`
	Name         string                    `json:"name"`
	Device       responseapi.ManagedDevice `json:"device"`
	SecretNames  []string                  `json:"secret_names"`
	Executors    []ResponseExecutor        `json:"executors"`
	ActiveSensor string                    `json:"active_sensor"`
	ActiveSince  time.Time                 `json:"active_since"`
	SwitchReason string                    `json:"switch_reason"`
	UpdatedBy    string                    `json:"updated_by"`
	UpdatedAt    time.Time                 `json:"updated_at"`

	unreadySince *time.Time
	identities   map[string]string
}

// ResponseDeviceChange 新建或修改设备。Secrets 中值为空的凭据沿用已保存的内容，没有列出的凭据删除。
type ResponseDeviceChange struct {
	ExpectedRevision int64                     `json:"expected_revision"`
	Name             string                    `json:"name"`
	Device           responseapi.ManagedDevice `json:"device"`
	Secrets          map[string]string         `json:"secrets"`
	Executors        []string                  `json:"executors"`
}

func responseDevices(ctx context.Context, tx pgx.Tx, tenant, id, lock string) ([]ResponseDevice, error) {
	rows, err := tx.Query(ctx, `SELECT id,revision,name,spec,secret_names,active_sensor,active_since,switch_reason,updated_by,updated_at,unready_since
		FROM response_devices WHERE tenant_id=$1 AND removed_at IS NULL AND ($2='' OR id=$2) ORDER BY id`+lock, tenant, id)
	if err != nil {
		return nil, err
	}
	devices, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (d ResponseDevice, err error) {
		d.Executors, d.identities = []ResponseExecutor{}, map[string]string{}
		err = row.Scan(&d.ID, &d.Revision, &d.Name, &d.Device, &d.SecretNames, &d.ActiveSensor, &d.ActiveSince, &d.SwitchReason, &d.UpdatedBy, &d.UpdatedAt, &d.unreadySince)
		return d, err
	})
	if err != nil {
		return nil, err
	}
	at := map[string]*ResponseDevice{}
	for i := range devices {
		at[devices[i].ID] = &devices[i]
	}
	rows, err = tx.Query(ctx, `SELECT e.device_id,e.sensor_id,e.sync_error,s.name,s.active,s.registration_id,s.last_seen,COALESCE(s.health,'{}')
		FROM response_device_executors e JOIN sensors s ON s.tenant_id=e.tenant_id AND s.id=e.sensor_id
		WHERE e.tenant_id=$1 AND ($2='' OR e.device_id=$2) ORDER BY e.device_id,e.position`, tenant, id)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var device, registration string
	var active bool
	var seen *time.Time
	var raw []byte
	var executor ResponseExecutor
	_, err = pgx.ForEachRow(rows, []any{&device, &executor.SensorID, &executor.Error, &executor.SensorName, &active, &registration, &seen, &raw}, func() error {
		d := at[device]
		if d == nil {
			return nil
		}
		var health model.HostHealth
		if err := json.Unmarshal(raw, &health); err != nil {
			return err
		}
		executor.State = executorState(*d, active, seen, health, now)
		executor.Active = executor.SensorID == d.ActiveSensor
		d.identities[executor.SensorID] = registration
		d.Executors = append(d.Executors, executor)
		return nil
	})
	return devices, err
}

func executorState(d ResponseDevice, active bool, seen *time.Time, h model.HostHealth, now time.Time) string {
	switch {
	case !active:
		return "disabled"
	case seen == nil || now.Sub(*seen) > executorOnline:
		return "offline"
	case h.ResponseManaged == nil:
		return "unsupported"
	case h.ResponseManaged.Revisions[d.ID] != d.Revision:
		return "pending"
	}
	for _, connector := range h.ResponseConnectors {
		if connector.ConnectorID == d.ID {
			if connector.Ready(now) {
				return "ready"
			}
			return "unavailable"
		}
	}
	if d.Device.Plugin != nil {
		return "plugin_missing"
	}
	return "unavailable"
}

func (p *Postgres) ResponseDevices(ctx context.Context, u model.Principal) (out []ResponseDevice, err error) {
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := responseTaskActor(ctx, tx, u); err != nil {
			return err
		}
		out, err = responseDevices(ctx, tx, u.TenantID, "", "")
		return err
	})
	return out, err
}

func (c ResponseDeviceChange) validate() error {
	if problem := c.Device.Validate(); problem != "" {
		return ResponseDeviceProblem(problem)
	}
	if !rollout.ValidName(c.Name) {
		return ResponseDeviceProblem("请填写设备名称，最多 128 个字")
	}
	if len(c.Executors) < 1 || len(c.Executors) > responseapi.MaxExecutors {
		return ResponseDeviceProblem("请选择 1 到 4 台执行采集器")
	}
	for i, id := range c.Executors {
		if !contract.ValidID(id) || slices.Contains(c.Executors[:i], id) {
			return ResponseDeviceProblem("执行采集器重复或编号无效")
		}
	}
	return nil
}

// SaveResponseDevice 保存设备并安排同步。地址、证书或网段改变后原有处置不能再控制，因此有生效中的处置时只允许更换凭据、名称和备用采集器。
func (p *Postgres) SaveResponseDevice(ctx context.Context, u model.Principal, vault *secrets.Vault, change ResponseDeviceChange, request string) (out ResponseDevice, err error) {
	change.Device = change.Device.Normalize()
	if err := change.validate(); err != nil {
		return out, err
	}
	if vault == nil {
		return out, secrets.ErrUnavailable
	}
	id := change.Device.ID
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := responseTaskActor(ctx, tx, u); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, u.TenantID+"/response-devices"); err != nil {
			return err
		}
		var revision int64
		var sealed string
		var previous responseapi.ManagedDevice
		var active string
		var removed *time.Time
		err := tx.QueryRow(ctx, `SELECT revision,secrets,spec,active_sensor,removed_at FROM response_devices WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, u.TenantID, id).Scan(&revision, &sealed, &previous, &active, &removed)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		exists := err == nil && removed == nil
		if exists && change.ExpectedRevision != revision || !exists && change.ExpectedRevision != 0 {
			return ErrConflict
		}
		values, err := mergeDeviceSecrets(vault, u.TenantID, id, revision, sealed, exists, change.Secrets)
		if err != nil {
			return err
		}
		if !change.Device.ValidSecrets(values) {
			return ResponseDeviceProblem("请填写设备访问凭据")
		}
		if exists && (previous.SHA256() != change.Device.SHA256() || !slices.Contains(change.Executors, active)) {
			if err := requireIdleDevice(ctx, tx, u.TenantID, id); err != nil {
				return err
			}
		}
		if err := deviceExecutorsAvailable(ctx, tx, u.TenantID, change); err != nil {
			return err
		}
		if !exists || !slices.Contains(change.Executors, active) {
			active = change.Executors[0]
		}
		raw, err := json.Marshal(values)
		if err != nil {
			return err
		}
		next, err := vault.Seal(u.TenantID, "response-device", id, revision+1, raw)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO response_devices(tenant_id,id,revision,name,spec,secrets,secret_names,active_sensor,updated_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT(tenant_id,id) DO UPDATE SET revision=excluded.revision,name=excluded.name,spec=excluded.spec,secrets=excluded.secrets,secret_names=excluded.secret_names,
			 active_since=CASE WHEN response_devices.active_sensor=excluded.active_sensor AND response_devices.removed_at IS NULL THEN response_devices.active_since ELSE clock_timestamp() END,
			 switch_reason=CASE WHEN response_devices.active_sensor=excluded.active_sensor AND response_devices.removed_at IS NULL THEN response_devices.switch_reason ELSE '' END,
			 active_sensor=excluded.active_sensor,unready_since=NULL,updated_by=excluded.updated_by,updated_at=clock_timestamp(),removed_at=NULL`,
			u.TenantID, id, revision+1, change.Name, change.Device, next, slices.Sorted(maps.Keys(values)), active, u.ID); err != nil {
			return sensorWriteError(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM response_device_executors WHERE tenant_id=$1 AND device_id=$2`, u.TenantID, id); err != nil {
			return err
		}
		for position, sensor := range change.Executors {
			if _, err := tx.Exec(ctx, `INSERT INTO response_device_executors(tenant_id,device_id,sensor_id,position) VALUES($1,$2,$3,$4)`, u.TenantID, id, sensor, position); err != nil {
				return err
			}
		}
		if err := insertOperationAudit(ctx, tx, u, "response.device.save", id, request); err != nil {
			return err
		}
		items, err := responseDevices(ctx, tx, u.TenantID, id, "")
		if err == nil {
			out = items[0]
		}
		return err
	})
	return out, err
}

func mergeDeviceSecrets(vault *secrets.Vault, tenant, id string, revision int64, sealed string, exists bool, change map[string]string) (map[string]string, error) {
	stored := map[string]string{}
	if exists {
		raw, err := vault.Open(tenant, "response-device", id, revision, sealed)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &stored); err != nil {
			return nil, err
		}
	}
	out := map[string]string{}
	for name, value := range change {
		if value == "" {
			value = stored[name]
		}
		out[name] = value
	}
	return out, nil
}

// requireIdleDevice 核对设备没有生效中的封禁或隔离，也没有未结束的任务。
func requireIdleDevice(ctx context.Context, tx pgx.Tx, tenant, connector string) error {
	var busy bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensor_tasks t CROSS JOIN LATERAL (SELECT convert_from(t.command,'UTF8')::jsonb->'payload' AS payload) c
		WHERE t.tenant_id=$1 AND t.kind LIKE 'response.%' AND t.created_at>now()-interval '2 hours' AND c.payload->>'connector_id'=$2
		AND (t.state IN ('queued','delivered','running') AND t.expires_at>now() OR t.kind IN ('response.block','response.isolate') AND t.delivery_count>0 AND t.state IN ('succeeded','unknown')
		 AND (c.payload->>'expires_at')::timestamptz>now()
		 AND NOT EXISTS(SELECT 1 FROM sensor_tasks r WHERE r.tenant_id=t.tenant_id AND r.kind IN ('response.read','response.revoke','response.isolation.read','response.release') AND r.state='succeeded'
		  AND r.receipt->'result'->'observation'->>'lease_id'=t.id AND r.receipt->'result'->'observation'->>'state' IN ('expired','revoked'))))`, tenant, connector).Scan(&busy)
	if err == nil && busy {
		return ErrDeviceBusy
	}
	return err
}

func deviceExecutorsAvailable(ctx context.Context, tx pgx.Tx, tenant string, change ResponseDeviceChange) error {
	rows, err := tx.Query(ctx, `SELECT s.name,s.active,(SELECT count(*) FROM response_device_executors e JOIN response_devices d ON d.tenant_id=e.tenant_id AND d.id=e.device_id AND d.removed_at IS NULL
		WHERE e.tenant_id=s.tenant_id AND e.sensor_id=s.id AND e.device_id<>$3) FROM sensors s WHERE s.tenant_id=$1 AND s.id=ANY($2)`, tenant, change.Executors, change.Device.ID)
	if err != nil {
		return err
	}
	var name string
	var active bool
	var devices int
	found := 0
	_, err = pgx.ForEachRow(rows, []any{&name, &active, &devices}, func() error {
		found++
		if !active {
			return ResponseDeviceProblem(name + " 已停用")
		}
		if devices >= responseapi.MaxManagedDevices {
			return ResponseDeviceProblem(name + " 已经登记了 8 台设备")
		}
		return nil
	})
	if err == nil && found != len(change.Executors) {
		return pgx.ErrNoRows
	}
	return err
}

// RemoveResponseDevice 删除设备和凭据，采集器在下一次同步时移除。
func (p *Postgres) RemoveResponseDevice(ctx context.Context, u model.Principal, id string, revision int64, request string) error {
	return p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := responseTaskActor(ctx, tx, u); err != nil {
			return err
		}
		var current int64
		if err := tx.QueryRow(ctx, `SELECT revision FROM response_devices WHERE tenant_id=$1 AND id=$2 AND removed_at IS NULL FOR UPDATE`, u.TenantID, id).Scan(&current); err != nil {
			return err
		}
		if current != revision {
			return ErrConflict
		}
		if err := requireIdleDevice(ctx, tx, u.TenantID, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE response_devices SET removed_at=clock_timestamp(),secrets='',secret_names='[]',updated_by=$3,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`, u.TenantID, id, u.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM response_device_executors WHERE tenant_id=$1 AND device_id=$2`, u.TenantID, id); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, u, "response.device.remove", id, request)
	})
}

// SwitchResponseExecutor 由管理员换台执行，例如原采集器恢复后换回。
func (p *Postgres) SwitchResponseExecutor(ctx context.Context, u model.Principal, id, sensor, request string) (out ResponseDevice, err error) {
	err = p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := responseTaskActor(ctx, tx, u); err != nil {
			return err
		}
		items, err := responseDevices(ctx, tx, u.TenantID, id, " FOR UPDATE")
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return pgx.ErrNoRows
		}
		d := items[0]
		at := slices.IndexFunc(d.Executors, func(e ResponseExecutor) bool { return e.SensorID == sensor })
		if at < 0 || d.ActiveSensor == sensor || d.Executors[at].State != "ready" {
			return ErrConflict
		}
		switched, err := switchExecutor(ctx, tx, u.TenantID, d, d.Executors[at], "管理员切换")
		if err != nil {
			return err
		}
		if !switched {
			return ErrExecutorBusy
		}
		if err := insertOperationAuditReason(ctx, tx, u, "response.device.switch", id, request, d.ActiveSensor+" → "+sensor); err != nil {
			return err
		}
		items, err = responseDevices(ctx, tx, u.TenantID, id, "")
		if err == nil {
			out = items[0]
		}
		return err
	})
	return out, err
}

// switchExecutor 在原采集器不可能再写设备之后换台：没有投递的任务取消，已投递的任务必须过期并留出余量。
// 采集器只执行平台签名的短期任务，任务到期后不会再写，因此不依赖设备侧的互斥能力。
func switchExecutor(ctx context.Context, tx pgx.Tx, tenant string, d ResponseDevice, next ResponseExecutor, reason string) (bool, error) {
	const scope = ` FROM sensor_tasks WHERE tenant_id=$1 AND sensor_id=$2 AND kind LIKE 'response.%' AND created_at>now()-interval '2 hours' AND convert_from(command,'UTF8')::jsonb->'payload'->>'connector_id'=$3`
	if _, err := tx.Exec(ctx, `UPDATE sensor_tasks SET state='cancelled',updated_at=clock_timestamp() WHERE tenant_id=$1 AND state='queued' AND delivery_count=0 AND id IN (SELECT id`+scope+`)`, tenant, d.ActiveSensor, d.ID); err != nil {
		return false, err
	}
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1`+scope+` AND state IN ('delivered','running','unknown') AND expires_at>now()-$4::interval)`, tenant, d.ActiveSensor, d.ID, executorFence).Scan(&pending); err != nil || pending {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE response_devices SET active_sensor=$3,active_since=clock_timestamp(),switch_reason=$4,unready_since=NULL WHERE tenant_id=$1 AND id=$2`, tenant, d.ID, next.SensorID, reason); err != nil {
		return false, err
	}
	// 应急停止中还没有签发的撤销改由新的采集器执行。
	_, err := tx.Exec(ctx, `UPDATE response_emergency_revocations q SET sensor_id=$4,registration_id=$5 FROM sensor_tasks t
		WHERE q.tenant_id=$1 AND q.sensor_id=$2 AND q.state='queued' AND t.tenant_id=q.tenant_id AND t.id=q.original_task_id AND t.kind LIKE 'response.%'
		AND convert_from(t.command,'UTF8')::jsonb->'payload'->>'connector_id'=$3`, tenant, d.ActiveSensor, d.ID, next.SensorID, d.identities[next.SensorID])
	return err == nil, err
}

// SweepResponseExecutors 在当前执行采集器持续不能执行时换到下一台可用的采集器。换台后不自动换回，避免来回切换。
func (p *Postgres) SweepResponseExecutors(ctx context.Context, tenant string) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		items, err := responseDevices(ctx, tx, tenant, "", " FOR UPDATE SKIP LOCKED")
		if err != nil {
			return err
		}
		for _, d := range items {
			current := slices.IndexFunc(d.Executors, func(e ResponseExecutor) bool { return e.Active })
			// 新配置同步到采集器需要几十秒，这段时间不算故障。
			healthy := current >= 0 && (d.Executors[current].State == "ready" || d.Executors[current].State == "pending" && d.Executors[current].Error == "")
			if healthy != (d.unreadySince == nil) {
				if _, err := tx.Exec(ctx, `UPDATE response_devices SET unready_since=CASE WHEN $3 THEN NULL ELSE clock_timestamp() END WHERE tenant_id=$1 AND id=$2`, tenant, d.ID, healthy); err != nil {
					return err
				}
				continue
			}
			next := slices.IndexFunc(d.Executors, func(e ResponseExecutor) bool { return !e.Active && e.State == "ready" })
			if healthy || next < 0 || time.Since(*d.unreadySince) < executorGrace {
				continue
			}
			reason := "原执行采集器离线"
			if current >= 0 && d.Executors[current].State != "offline" {
				reason = "原执行采集器不能连接设备"
			}
			switched, err := switchExecutor(ctx, tx, tenant, d, d.Executors[next], reason)
			if err != nil {
				return err
			}
			if !switched {
				continue
			}
			change := RandomID("takeover_")
			if _, err := tx.Exec(ctx, `INSERT INTO operation_audits(tenant_id,user_id,action,object_id,request_id,source_ip,user_agent,reason,expires_at)
				VALUES($1,'system','response.device.takeover',$2,$3,'','',$4,now()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180)))`,
				tenant, d.ID, change, reason+"："+d.ActiveSensor+" → "+d.Executors[next].SensorID); err != nil {
				return err
			}
			if err := queueResponseNotice(ctx, tx, tenant, notify.ResponseEvent{Kind: notify.ResponseExecutorSwitched, ObjectID: change, OccurredAt: time.Now().UTC()}); err != nil {
				return err
			}
		}
		return nil
	})
}

// responseExecutor 返回实际执行任务的采集器。平台集中配置的设备使用当前执行采集器，其余设备使用指定的采集器。
func responseExecutor(ctx context.Context, tx pgx.Tx, tenant, sensor string, payload json.RawMessage) (string, error) {
	var intent struct {
		ConnectorID string `json:"connector_id"`
	}
	if json.Unmarshal(payload, &intent) != nil || !contract.ValidID(intent.ConnectorID) {
		return sensor, nil
	}
	var active string
	err := tx.QueryRow(ctx, `SELECT active_sensor FROM response_devices WHERE tenant_id=$1 AND id=$2 AND removed_at IS NULL FOR SHARE`, tenant, intent.ConnectorID).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) {
		return sensor, nil
	}
	return active, err
}

func executorIdentity(ctx context.Context, tx pgx.Tx, id transport.SensorIdentity, payload json.RawMessage) (transport.SensorIdentity, error) {
	active, err := responseExecutor(ctx, tx, id.TenantID, id.SensorID, payload)
	if err != nil || active == id.SensorID {
		return id, err
	}
	id.SensorID = active
	return id, tx.QueryRow(ctx, `SELECT registration_id FROM sensors WHERE tenant_id=$1 AND id=$2`, id.TenantID, active).Scan(&id.RegistrationID)
}

func takenOver(ctx context.Context, tx pgx.Tx, tenant, connector, sensor string) (out bool, err error) {
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM response_devices WHERE tenant_id=$1 AND id=$2 AND active_sensor=$3 AND removed_at IS NULL)`, tenant, connector, sensor).Scan(&out)
	return out, err
}

// DeviceSync 是一台采集器应当保存的全部集中配置设备。
type DeviceSync struct {
	Tenant, SensorID, RegistrationID string
	Bundle                           responseapi.ManagedBundle
}

// ResponseDeviceSyncs 列出配置与采集器不一致、并且已经过了重试间隔的采集器。
func (p *Postgres) ResponseDeviceSyncs(ctx context.Context, tenant string, vault *secrets.Vault) (out []DeviceSync, err error) {
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT s.id,s.registration_id,s.health->'response_managed'->'revisions',
			COALESCE((SELECT jsonb_object_agg(d.id,d.revision) FROM response_device_executors e JOIN response_devices d ON d.tenant_id=e.tenant_id AND d.id=e.device_id AND d.removed_at IS NULL WHERE e.tenant_id=s.tenant_id AND e.sensor_id=s.id),'{}')
			FROM sensors s WHERE s.tenant_id=$1 AND s.active AND s.last_seen>now()-$2::interval AND s.health ? 'response_managed'
			AND NOT EXISTS(SELECT 1 FROM response_device_executors e WHERE e.tenant_id=s.tenant_id AND e.sensor_id=s.id AND e.synced_at>now()-$3::interval)`, tenant, executorOnline, deviceSyncInterval)
		if err != nil {
			return err
		}
		item := DeviceSync{Tenant: tenant}
		var applied, desired map[string]int64
		if _, err := pgx.ForEachRow(rows, []any{&item.SensorID, &item.RegistrationID, &applied, &desired}, func() error {
			if !maps.Equal(applied, desired) {
				out = append(out, item)
			}
			applied, desired = nil, nil
			return nil
		}); err != nil {
			return err
		}
		for i := range out {
			if out[i].Bundle, err = deviceBundle(ctx, tx, tenant, out[i].SensorID, vault); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

func deviceBundle(ctx context.Context, tx pgx.Tx, tenant, sensor string, vault *secrets.Vault) (responseapi.ManagedBundle, error) {
	out := responseapi.ManagedBundle{SchemaVersion: responseapi.ManagedSchema, Devices: []responseapi.ManagedEntry{}}
	rows, err := tx.Query(ctx, `SELECT d.spec,d.revision,d.secrets FROM response_device_executors e JOIN response_devices d ON d.tenant_id=e.tenant_id AND d.id=e.device_id AND d.removed_at IS NULL
		WHERE e.tenant_id=$1 AND e.sensor_id=$2 ORDER BY d.id`, tenant, sensor)
	if err != nil {
		return out, err
	}
	var entry responseapi.ManagedEntry
	var sealed string
	_, err = pgx.ForEachRow(rows, []any{&entry.Device, &entry.Revision, &sealed}, func() error {
		if vault == nil {
			return secrets.ErrUnavailable
		}
		raw, err := vault.Open(tenant, "response-device", entry.Device.ID, entry.Revision, sealed)
		if err != nil {
			return err
		}
		entry.Secrets = map[string]string{}
		if err := json.Unmarshal(raw, &entry.Secrets); err != nil {
			return err
		}
		out.Devices = append(out.Devices, entry)
		entry = responseapi.ManagedEntry{}
		return nil
	})
	return out, err
}

// SaveResponseDeviceSync 记录同步结果，页面据此说明没有生效的原因。
func (p *Postgres) SaveResponseDeviceSync(ctx context.Context, tenant, sensor, problem string) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE response_device_executors SET synced_at=clock_timestamp(),sync_error=$3 WHERE tenant_id=$1 AND sensor_id=$2`, tenant, sensor, problem)
		return err
	})
}
