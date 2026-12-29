// Package store 将租户作用域绑定到事务，不在连接池中遗留会话级租户设置。
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/qualityevent"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/transport"
)

type Postgres struct {
	Pool *pgxpool.Pool
	// RuleVault 解开平台内置规则，只有平台进程持有。
	RuleVault *secrets.Vault
	// IndexLayout 决定新路由冻结的共享索引时间分区；既有路由沿用创建时的索引。
	IndexLayout       contract.IndexLayout
	sampleSweepMu     sync.Mutex
	sampleSweepAfter  string
	historySweepMu    sync.Mutex
	historySweepAfter string
	packetSweepMu     sync.Mutex
	packetSweepAfter  string
	packetColdMu      sync.Mutex
	packetColdAfter   string
	collection        collectionCache
	routesMu          sync.Mutex
	routes            map[routeKey]Route
}

var ErrSensorInactive = errors.New("探针身份已停用或未注册")

func RandomID(prefix string) string {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return prefix + hex.EncodeToString(b)
}
func Token() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func Hash(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
func Open(ctx context.Context, dsn string) (*Postgres, error) {
	return OpenPool(ctx, dsn, 0)
}

// OpenPool 按并发需要设置连接上限，0 表示默认的 16 个。
func OpenPool(ctx context.Context, dsn string, connections int32) (*Postgres, error) {
	c, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		return nil, e
	}
	c.MaxConns = connections
	if connections < 1 {
		c.MaxConns = 16
	}
	c.MinConns = 2
	c.MaxConnLifetime = 30 * time.Minute
	p, e := pgxpool.NewWithConfig(ctx, c)
	if e != nil {
		return nil, e
	}
	if e = p.Ping(ctx); e != nil {
		p.Close()
		return nil, e
	}
	return &Postgres{Pool: p}, nil
}
func (p *Postgres) Close() { p.Pool.Close() }
func (p *Postgres) TenantTx(ctx context.Context, tenant string, fn func(pgx.Tx) error) error {
	return p.tenantTx(ctx, tenant, pgx.TxOptions{}, fn)
}

func (p *Postgres) tenantTx(ctx context.Context, tenant string, options pgx.TxOptions, fn func(pgx.Tx) error) error {
	if !contract.ValidID(tenant) {
		return fmt.Errorf("租户标识不合法")
	}
	// 标识已限定为小写字母、数字、下划线和短横线。开始事务与绑定租户在一次往返内完成。
	begin := "begin"
	if options.IsoLevel != "" {
		begin += " isolation level " + string(options.IsoLevel)
	}
	if options.AccessMode != "" {
		begin += " " + string(options.AccessMode)
	}
	tx, e := p.Pool.BeginTx(ctx, pgx.TxOptions{BeginQuery: begin + "; set local starbeacon.tenant_id='" + tenant + "'"})
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if e = fn(tx); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// tenantRow 在一次往返内绑定租户并读取一行。两条语句处于同一隐式事务，绑定随之失效，不影响连接复用。
func (p *Postgres) tenantRow(ctx context.Context, tenant, query string, arguments []any, targets ...any) error {
	if !contract.ValidID(tenant) {
		return fmt.Errorf("租户标识不合法")
	}
	var batch pgx.Batch
	batch.Queue("SELECT set_config('starbeacon.tenant_id',$1,true)", tenant)
	batch.Queue(query, arguments...)
	results := p.Pool.SendBatch(ctx, &batch)
	if _, e := results.Exec(); e != nil {
		_ = results.Close()
		return e
	}
	e := results.QueryRow().Scan(targets...)
	if closed := results.Close(); e == nil {
		e = closed
	}
	return e
}

func (p *Postgres) VerifyRuntimeRole(ctx context.Context) error {
	var bad bool
	// 连接身份与有效角色都不能持有或切换到特权角色；检查整个业务 schema，避免漏掉后续迁移中的表。
	e := p.Pool.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_roles r WHERE (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication) AND
  (r.rolname IN(current_user,session_user,$1) OR pg_has_role(session_user,r.oid,'SET') OR pg_has_role($1,r.oid,'SET')))
 OR EXISTS(SELECT 1 FROM pg_tables t WHERE t.schemaname IN('public','starbeacon_jobs') AND
  (pg_has_role(current_user,t.tableowner,'USAGE') OR pg_has_role(session_user,t.tableowner,'USAGE') OR pg_has_role($1,t.tableowner,'USAGE')
   OR pg_has_role(session_user,t.tableowner,'SET') OR pg_has_role($1,t.tableowner,'SET')))`, p.Pool.Config().ConnConfig.User).Scan(&bad)
	if e != nil {
		return e
	}
	if bad {
		return fmt.Errorf("运行账号不能持有管理角色、BYPASSRLS、复制或业务表所有者的直接、继承或可切换权限")
	}
	return nil
}
func (p *Postgres) Password(ctx context.Context, username string) (model.Principal, string, error) {
	var u model.Principal
	var hash string
	e := p.Pool.QueryRow(ctx, `SELECT u.id,u.tenant_id,u.username,u.role,u.password_hash,u.revision,u.decision_policy_access,u.incident_access,u.governance_role FROM users u JOIN tenants t ON t.id=u.tenant_id WHERE u.username=$1 AND u.active AND t.active AND NOT u.federated`, username).Scan(&u.ID, &u.TenantID, &u.Username, &u.Role, &hash, &u.CredentialRevision, &u.DecisionPolicyAccess, &u.IncidentAccess, &u.GovernanceRole)
	if errors.Is(e, pgx.ErrNoRows) {
		e = model.ErrUnauthenticated
	}
	if e == nil {
		e = p.resolveAccess(ctx, &u)
	}
	return u, hash, e
}
func (p *Postgres) CreateSession(ctx context.Context, u model.Principal) (string, string, error) {
	token, csrf := Token(), Token()
	e := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		var accepted bool
		if err := tx.QueryRow(ctx, `SELECT public.create_tenant_session($1,$2,$3,$4,$5)`, u.ID, u.Role, u.CredentialRevision, Hash(token), csrf).Scan(&accepted); err != nil {
			return err
		}
		if !accepted {
			return model.ErrUnauthenticated
		}
		return nil
	})
	return token, csrf, e
}
func (p *Postgres) Session(ctx context.Context, token string) (model.Principal, error) {
	var u model.Principal
	e := p.Pool.QueryRow(ctx, `SELECT u.id,u.tenant_id,u.username,u.role,s.csrf_token,u.revision,u.decision_policy_access,u.incident_access,u.governance_role,u.federated
	 FROM sessions s JOIN users u ON u.id=s.user_id JOIN tenants t ON t.id=u.tenant_id
	 WHERE s.token_hash=$1 AND s.expires_at>now() AND u.active AND t.active AND (NOT u.federated OR u.federated_until>now())`, Hash(token)).
		Scan(&u.ID, &u.TenantID, &u.Username, &u.Role, &u.CSRF, &u.CredentialRevision, &u.DecisionPolicyAccess, &u.IncidentAccess, &u.GovernanceRole, &u.Federated)
	if errors.Is(e, pgx.ErrNoRows) {
		e = model.ErrUnauthenticated
	}
	if e == nil {
		e = p.resolveAccess(ctx, &u)
	}
	return u, e
}
func (p *Postgres) DeleteSession(ctx context.Context, token string) error {
	_, e := p.Pool.Exec(ctx, "DELETE FROM sessions WHERE token_hash=$1", Hash(token))
	return e
}

func (p *Postgres) CloseSession(ctx context.Context, u model.Principal, token string) error {
	return p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$2 AND token_hash=$3
		 AND EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2)`, u.TenantID, u.ID, Hash(token))
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		phase := "logout"
		if u.Federated {
			phase = "oidc_logout"
		}
		return federatedLoginAudit(ctx, tx, u.TenantID, u.Username, phase, true, false)
	})
}
func (p *Postgres) LoginAudit(ctx context.Context, u model.Principal, success bool) error {
	meta := model.RequestMetadataFrom(ctx)
	if u.TenantID == "" {
		_, e := p.Pool.Exec(ctx, `INSERT INTO login_audits(tenant_id,username,success,source_ip,user_agent,request_id) VALUES(NULL,$1,$2,$3,$4,$5)`, u.Username, success, meta.SourceIP, meta.UserAgent, meta.RequestID)
		return e
	}
	return p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		_, e := tx.Exec(ctx, `INSERT INTO login_audits(tenant_id,username,success,source_ip,user_agent,request_id,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='logins'),180)))`, u.TenantID, u.Username, success, meta.SourceIP, meta.UserAgent, meta.RequestID)
		return e
	})

}
func (p *Postgres) Sensors(ctx context.Context, tenant string) ([]model.Sensor, error) {
	out := make([]model.Sensor, 0)
	e := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, e := tx.Query(ctx, "SELECT id,name,registration_id,active,created_at,last_seen,health - 'packet_retention',metadata_revision,COALESCE(group_id,''),site,description,metadata_updated_at FROM sensors WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 500", tenant)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var s model.Sensor
			if e = rows.Scan(&s.ID, &s.Name, &s.RegistrationID, &s.Active, &s.CreatedAt, &s.LastSeen, &s.Health, &s.MetadataRevision, &s.GroupID, &s.Site, &s.Description, &s.MetadataUpdatedAt); e != nil {
				return e
			}
			s.Status = "offline"
			if s.LastSeen != nil && time.Since(*s.LastSeen) < 35*time.Second {
				s.Status = "online"
			}
			if !s.Active {
				s.Status = "disabled"
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, e
}
func (p *Postgres) SensorActive(ctx context.Context, id transport.SensorIdentity) error {
	return p.TenantTx(ctx, id.TenantID, func(tx pgx.Tx) error {
		var ok bool
		e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensors s JOIN tenants t ON t.id=s.tenant_id WHERE s.tenant_id=$1 AND s.id=$2 AND s.registration_id=$3 AND s.active AND t.active)`, id.TenantID, id.SensorID, id.RegistrationID).Scan(&ok)
		if e != nil {
			return e
		}
		if !ok {
			return ErrSensorInactive
		}
		return nil
	})
}
func (p *Postgres) Heartbeat(ctx context.Context, id transport.SensorIdentity, h model.HostHealth) error {
	if h.ProtocolCapabilities != nil && h.ProtocolCapabilities.Validate() != nil {
		return fmt.Errorf("协议能力观测格式无效")
	}
	quality, err := qualityevent.Observation(h, time.Now().UTC())
	if err != nil {
		return err
	}
	metrics, err := takeSensorMetrics(&h, time.Now())
	if err != nil {
		return err
	}
	b, e := json.Marshal(h)
	if e != nil {
		return e
	}
	return p.TenantTx(ctx, id.TenantID, func(tx pgx.Tx) error {
		var site string
		var siteState []byte
		e := tx.QueryRow(ctx, "UPDATE sensors SET last_seen=now(),health=$4 WHERE tenant_id=$1 AND id=$2 AND registration_id=$3 AND active RETURNING site,site_quality_state", id.TenantID, id.SensorID, id.RegistrationID, b).Scan(&site, &siteState)
		if errors.Is(e, pgx.ErrNoRows) {
			return fmt.Errorf("探针未注册或已停用")
		}
		if e != nil {
			return e
		}
		if err := recordSensorMetrics(ctx, tx, id, metrics); err != nil {
			return err
		}
		period := p.IndexLayout.For("context").Period
		if err := recordRuleQuality(ctx, tx, id, h, quality); err != nil {
			return err
		}
		if err := recordQuality(ctx, tx, id, quality, period); err != nil {
			return err
		}
		return recordSiteQuality(ctx, tx, id, site, h, siteState, period)
	})
}

// Route 绑定采集器数据流与路由日。Index 为创建时冻结的共享索引，重试与重投沿用同一索引。
type Route struct {
	Token, TenantID, SensorID, RegistrationID, StreamID, Partition, Index string
	ExpiresAt                                                             time.Time
}

func (p *Postgres) Route(ctx context.Context, id transport.SensorIdentity, stream string) (Route, error) {
	var r Route
	r.TenantID = id.TenantID
	r.SensorID = id.SensorID
	r.RegistrationID = id.RegistrationID
	r.StreamID = stream
	category, err := eventCategory(stream)
	if err != nil {
		return r, err
	}
	period := p.IndexLayout.For(stream).Period
	e := p.TenantTx(ctx, id.TenantID, func(tx pgx.Tx) error {
		// 路由日与保留期在同一事务读取；重试和重投沿用同一路由，因而写入同一共享索引。
		var day string
		var days int
		if err := tx.QueryRow(ctx, `SELECT (now() AT TIME ZONE 'UTC')::date::text,COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category=$2),180)`, id.TenantID, category).Scan(&day, &days); err != nil {
			return err
		}
		index, err := contract.EventIndexName(stream, days, period, day)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO routes(token,tenant_id,sensor_id,registration_id,stream_id,partition_day,expires_at,index_name) VALUES($1,$2,$3,$4,$5,$6::date,now()+interval '180 days',$7) ON CONFLICT(tenant_id,sensor_id,registration_id,stream_id,partition_day) DO UPDATE SET token=routes.token RETURNING token,partition_day::text,expires_at,index_name`, Token(), id.TenantID, id.SensorID, id.RegistrationID, stream, day, index).Scan(&r.Token, &r.Partition, &r.ExpiresAt, &r.Index)
	})
	return r, e
}

// routeCacheLimit 限制缓存的路由数量，超过后整体清空，由后续批次重新读取。
const routeCacheLimit = 1 << 16

type routeKey struct{ tenant, sensor, registration, token, stream string }

// ResolveRoute 核对批次携带的路由。路由建立后不再修改，读到后缓存至到期，接入时每批少一次数据库往返。
// 采集器是否停用由证书核对负责，不受这里的缓存影响。
func (p *Postgres) ResolveRoute(ctx context.Context, id transport.SensorIdentity, token, stream string) (Route, error) {
	key := routeKey{id.TenantID, id.SensorID, id.RegistrationID, token, stream}
	p.routesMu.Lock()
	r, known := p.routes[key]
	p.routesMu.Unlock()
	if known && time.Now().Before(r.ExpiresAt) {
		return r, nil
	}
	r = Route{}
	if err := p.tenantRow(ctx, id.TenantID, "SELECT token,tenant_id,sensor_id,registration_id,stream_id,partition_day::text,expires_at,index_name FROM routes WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3 AND token=$4 AND stream_id=$5 AND expires_at>now()",
		[]any{id.TenantID, id.SensorID, id.RegistrationID, token, stream}, &r.Token, &r.TenantID, &r.SensorID, &r.RegistrationID, &r.StreamID, &r.Partition, &r.ExpiresAt, &r.Index); err != nil {
		return r, err
	}
	p.routesMu.Lock()
	defer p.routesMu.Unlock()
	if p.routes == nil || len(p.routes) >= routeCacheLimit {
		p.routes = map[routeKey]Route{}
	}
	p.routes[key] = r
	return r, nil
}
func (p *Postgres) SetSensorActive(ctx context.Context, u model.Principal, id string, active bool, request string) error {
	return p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		tag, e := tx.Exec(ctx, "UPDATE sensors SET active=$3 WHERE tenant_id=$1 AND id=$2 AND lifecycle_state=''", u.TenantID, id, active)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		return insertOperationAudit(ctx, tx, u, fmt.Sprintf("sensor.active=%t", active), id, request)
	})
}
