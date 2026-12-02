//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/accounts"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
)

func governanceMember(t *testing.T, ctx context.Context, db *store.Postgres, actor model.Principal, name string) (accounts.Record, string) {
	t.Helper()
	password, enabled := store.Token(), true
	member, err := db.CreateUser(ctx, actor, store.Token(), accounts.Create{Username: name, Password: password, Role: "viewer", Active: &enabled})
	require(t, err)
	return member, password
}

func TestGovernanceRoleAndFederationRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f, admin, foreign, _ := accountFixture(t, ctx)
	db := f.Runtime
	member, password := governanceMember(t, ctx, db, admin, "值班授权验收")
	initial, _, err := db.Password(ctx, member.Username)
	require(t, err)
	old, _, err := db.CreateSession(ctx, initial)
	require(t, err)
	role := governance.RoleChange{ID: "role_owned", Name: "策略值班员", Enabled: true,
		AccessProfile: model.AccessProfile{Permissions: []string{model.DecisionAccess}}}
	created, err := db.SaveGovernanceRole(ctx, admin, role)
	require(t, err)
	assign := governance.Assignment{UserID: member.ID, RoleID: role.ID, ExpectedRevision: member.Revision}
	if err := db.AssignGovernanceRole(ctx, foreign, assign); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("跨租户分配未拒绝：%v", err)
	}
	require(t, db.AssignGovernanceRole(ctx, admin, assign))
	if _, err := db.Session(ctx, old); !errors.Is(err, model.ErrUnauthenticated) {
		t.Fatalf("旧会话未撤销：%v", err)
	}
	current, _, err := db.Password(ctx, member.Username)
	require(t, err)
	if current.GovernanceRole != role.ID || !current.CanManageDecisionPolicies() || !current.HasAccess(model.ObserveAccess) || current.CanInvestigateIncidents() {
		t.Fatal("单一策略权限未转为完整策略入口，或扩大了事件授权")
	}
	operator := authenticatedFaultHTTP(t, ctx, db, &platform.API{DB: db}, member.Username, password)
	operator.request("GET", "/decision-policies", "", nil, nil, 200)
	operator.request("GET", "/audits/operations", "", nil, nil, 403)
	operator.request("POST", "/alerts/groups", "", map[string]string{}, nil, 403)
	role.ExpectedRevision = created.Revision
	role.Permissions = []string{model.AuditReadAccess}
	_, err = db.SaveGovernanceRole(ctx, admin, role)
	require(t, err)
	operator.request("GET", "/auth/me", "", nil, nil, 401)
	auditor := authenticatedFaultHTTP(t, ctx, db, &platform.API{DB: db}, member.Username, password)
	auditor.request("GET", "/audits/operations", "", nil, nil, 200)
	auditor.request("GET", "/decision-policies", "", nil, nil, 403)
	auditor.request("GET", "/governance/roles", "", nil, nil, 403)
	reading, _, err := db.Password(ctx, member.Username)
	require(t, err)
	require(t, db.AssignGovernanceRole(ctx, admin, governance.Assignment{UserID: member.ID, RoleID: governance.Operator, ExpectedRevision: reading.CredentialRevision}))
	investigator := authenticatedFaultHTTP(t, ctx, db, &platform.API{DB: db}, member.Username, password)
	investigator.request("GET", "/incidents", "", nil, nil, 200)
	investigator.request("GET", "/sensor-groups", "", nil, nil, 200)
	investigator.request("GET", "/inventory/groups", "", nil, nil, 200)
	investigator.request("POST", "/alerts/groups", "", map[string]string{}, nil, 400)
	investigator.request("POST", "/alerts/assign", "", map[string]string{}, nil, 400)
	investigator.request("GET", "/alerts/alert_owned/assessment/history", "", nil, nil, 503)
	auditor.request("GET", "/auth/me", "", nil, nil, 401)

	issuer := "https://identity.example.test/realms/owned"
	link := governance.FederationLink{UserID: member.ID, Issuer: issuer, Subject: "fixture-subject", Enabled: true}
	require(t, db.SaveFederationLink(ctx, admin, link))
	if _, _, err := db.Password(ctx, member.Username); !errors.Is(err, model.ErrUnauthenticated) {
		t.Fatalf("联邦账号仍可使用本地密码：%v", err)
	}
	investigator.request("GET", "/auth/me", "", nil, nil, 401)
	require(t, db.SaveFederationGroup(ctx, admin, governance.GroupMapping{Group: "/staff", RoleID: governance.Viewer, Priority: 20, Enabled: true}))
	require(t, db.SaveFederationGroup(ctx, admin, governance.GroupMapping{Group: "/auditors", RoleID: governance.Auditor, Priority: 10, Enabled: true}))
	token, end, err := db.FederatedLogin(ctx, admin.TenantID, issuer, link.Subject, []string{"/staff", "/auditors"})
	require(t, err)
	federated, err := db.Session(ctx, token)
	require(t, err)
	if !federated.Federated || !federated.HasAccess(model.AuditReadAccess) || federated.GovernanceRole != governance.Auditor || time.Until(end) > 30*time.Minute {
		t.Fatal("实际联邦授权未按组优先级和会话期限生效")
	}
	if _, _, err := db.FederatedLogin(ctx, admin.TenantID, issuer, link.Subject, []string{"/unmapped"}); !errors.Is(err, governance.ErrDenied) {
		t.Fatalf("无已授权组仍可登录：%v", err)
	}
	if _, err := db.Session(ctx, token); !errors.Is(err, model.ErrUnauthenticated) {
		t.Fatalf("外部组消失后旧会话未撤销：%v", err)
	}
	require(t, db.SaveFederationGroup(ctx, admin, governance.GroupMapping{Group: "/admins", RoleID: governance.Administrator, Priority: 10, Enabled: true}))
	adminToken, _, err := db.FederatedLogin(ctx, admin.TenantID, issuer, link.Subject, []string{"/admins"})
	require(t, err)
	remoteAdmin, err := db.Session(ctx, adminToken)
	require(t, err)
	active := false
	_, err = db.ChangeUser(ctx, remoteAdmin, admin.ID, "protect_local_admin", accounts.Change{
		ExpectedRevision: admin.CredentialRevision, Role: "admin", Active: &active,
	})
	if !errors.Is(err, accounts.ErrProtected) {
		t.Fatalf("联邦管理员可以停用最后一名本地管理员：%v", err)
	}
	err = db.SaveFederationLink(ctx, remoteAdmin, governance.FederationLink{UserID: admin.ID, Issuer: issuer, Subject: "local-admin", Enabled: true})
	if !errors.Is(err, accounts.ErrProtected) {
		t.Fatalf("联邦管理员可以绑定最后一名本地管理员：%v", err)
	}
}

func TestGovernanceAssetRoleLimitsInventoryAndObservations(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f, admin, _, _ := accountFixture(t, ctx)
	db := f.Runtime
	for _, group := range []string{"group_visible", "group_hidden"} {
		_, err := db.SaveInventory(ctx, admin, "groups", group, 0, json.RawMessage(`{"name":"验收资产组","active":true}`), group)
		require(t, err)
		raw := json.RawMessage(`{"name":"验收终端","group_id":"` + group + `","network_domain":"` + group + `","active":true,"criticality":"normal","interfaces":[{"name":"eth0","ips":["192.0.2.17"]}]}`)
		_, err = db.SaveInventory(ctx, admin, "assets", "asset_"+group, 0, raw, group)
		require(t, err)
		_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,$2,$2,$3,true)`, admin.TenantID, "sensor_"+group, "registration_"+group)
		require(t, err)
		_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO ingest_sources(tenant_id,id,kind,source_key,sensor_id,registration_id,network_domain,
		 name,owner_id,state,revision,events_per_second,bytes_per_second,verified_at)
		 VALUES($1,$2,'eve','default',$3,$4,$5,'验收来源',$6,'active',1,100,8192,now())`,
			admin.TenantID, "ingest_"+group, "sensor_"+group, "registration_"+group, group, admin.ID)
		require(t, err)
	}
	member, password := governanceMember(t, ctx, db, admin, "有限范围观察员")
	role, err := db.SaveGovernanceRole(ctx, admin, governance.RoleChange{ID: "role_asset_scope", Name: "查看验收资产", Enabled: true,
		AccessProfile: model.AccessProfile{Permissions: []string{model.ObserveAccess}, AssetGroup: "group_visible"}})
	require(t, err)
	require(t, db.AssignGovernanceRole(ctx, admin, governance.Assignment{UserID: member.ID, RoleID: role.ID, ExpectedRevision: member.Revision}))
	client := authenticatedFaultHTTP(t, ctx, db, &platform.API{DB: db}, member.Username, password)
	var list inventory.Page
	client.request("GET", "/inventory/assets", "", nil, &list, 200)
	if len(list.Items) != 1 || list.Items[0].ID != "asset_group_visible" {
		t.Fatalf("资产组范围未在服务端过滤：%v", list.Items)
	}
	client.request("GET", "/inventory/assets/asset_group_hidden", "", nil, nil, 404)
	client.request("GET", "/inventory/assets/asset_group_hidden/history", "", nil, &list, 200)
	if len(list.Items) != 0 {
		t.Fatal("读取到未授权资产的历史版本")
	}
	client.request("GET", "/inventory/groups", "", nil, nil, 403)
	client.request("POST", "/alerts/export", "", map[string]string{}, nil, 403)
	scope, err := db.AssetObservationScope(ctx, admin.TenantID, "group_visible")
	require(t, err)
	if len(scope) != 1 || scope[0].Sensor != "sensor_group_visible" || scope[0].Registration != "registration_group_visible" ||
		len(scope[0].Addresses) != 1 || scope[0].Addresses[0] != "192.0.2.17" || scope[0].Since.IsZero() {
		t.Fatalf("同 IP 不同网域或探针的原始数据范围混淆：%+v", scope)
	}
}

func TestGovernanceServiceCredentialRotationAndRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f, admin, foreign, _ := accountFixture(t, ctx)
	db := f.Runtime
	service, err := db.CreateGovernanceService(ctx, admin, governance.ServiceCreate{
		Name: "验收读端", Kind: "api", Scopes: []string{governance.ServiceAlerts}, Days: 10,
	})
	require(t, err)
	page, err := db.GovernanceServices(ctx, admin)
	require(t, err)
	data, err := json.Marshal(page)
	require(t, err)
	if service.Token == "" || len(page) != 1 || strings.Contains(string(data), service.Token) {
		t.Fatal("服务密钥未一次性交付，或从目录泄露")
	}
	for _, other := range []struct{ token, scope string }{
		{service.Token, governance.ServiceTraffic},
		{strings.Replace(service.Token, admin.TenantID, foreign.TenantID, 1), governance.ServiceAlerts},
	} {
		if _, err := db.AuthorizeService(ctx, other.token, other.scope); !errors.Is(err, governance.ErrDenied) {
			t.Fatalf("非授权租户或能力访问未拒绝：%v", err)
		}
	}
	grant, err := db.AuthorizeService(ctx, service.Token, governance.ServiceAlerts)
	require(t, err)
	if grant.Tenant != admin.TenantID || grant.Service.ID != service.Service.ID {
		t.Fatal("服务凭据未绑定原租户和服务身份")
	}
	rotated, err := db.ChangeGovernanceService(ctx, admin, service.Service.ID, service.Service.Revision, "rotate", 20)
	require(t, err)
	if _, err := db.AuthorizeService(ctx, service.Token, governance.ServiceAlerts); !errors.Is(err, governance.ErrDenied) {
		t.Fatalf("轮换后旧密钥仍可用：%v", err)
	}
	_, err = db.AuthorizeService(ctx, rotated.Token, governance.ServiceAlerts)
	require(t, err)
	_, err = db.ChangeGovernanceService(ctx, admin, service.Service.ID, rotated.Service.Revision, "revoke", 0)
	require(t, err)
	if _, err := db.AuthorizeService(ctx, rotated.Token, governance.ServiceAlerts); !errors.Is(err, governance.ErrDenied) {
		t.Fatalf("撤销后密钥仍可用：%v", err)
	}
	var audits int
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action LIKE 'governance.service.%'`, admin.TenantID).Scan(&audits))
	if audits != 5 {
		t.Fatalf("服务身份审计漏记或错记，共 %d 项", audits)
	}
	binding := governance.ConnectorIdentity{SensorID: "sensor_owned", RegistrationID: "registration_owned", ConnectorID: "connector_owned", DeviceID: "device_owned"}
	_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active,health) VALUES($1,$2,'验收探针',$3,true,$4)`,
		admin.TenantID, binding.SensorID, binding.RegistrationID,
		json.RawMessage(`{"response_connectors":[{"connector_id":"connector_owned","device_id":"device_owned","status":"ready"},{"connector_id":"connector_other","device_id":"device_other","status":"ready"}]}`))
	require(t, err)
	connector, err := db.CreateGovernanceService(ctx, admin, governance.ServiceCreate{
		Name: "设备观测", Kind: "connector", Scopes: []string{governance.ServiceConnector}, Connector: &binding, Days: 10,
	})
	require(t, err)
	observed, err := db.AuthorizeService(ctx, connector.Token, governance.ServiceConnector)
	require(t, err)
	if observed.Observation == nil || observed.Observation.ConnectorID != binding.ConnectorID || observed.Observation.DeviceID != binding.DeviceID {
		t.Fatal("连接器服务凭据未绑定到确切设备")
	}
	_, err = f.Owner.Pool.Exec(ctx, `UPDATE sensors SET active=false WHERE tenant_id=$1 AND id=$2`, admin.TenantID, binding.SensorID)
	require(t, err)
	if _, err := db.AuthorizeService(ctx, connector.Token, governance.ServiceConnector); !errors.Is(err, governance.ErrDenied) {
		t.Fatalf("停用探针后连接器仍可读取观测：%v", err)
	}
}

func TestGovernanceAuditArchiveIntegrityHoldAndExpiry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f, admin, foreign, _ := accountFixture(t, ctx)
	db := f.Runtime
	local, err := packetarchive.NewLocalObjects(filepath.Join(t.TempDir(), "private"))
	require(t, err)
	storage := &packetarchive.AuditObjects{ObjectStorage: local}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	start := time.Now().Add(-time.Second)
	require(t, db.RecordAccessAudit(ctx, admin, "search.query.alerts", "owned_query", "成功"))
	input := store.AuditArchiveInput{Category: "operations", Start: start, End: time.Now()}
	archive, err := db.CreateAuditArchive(ctx, admin, input, storage, key)
	require(t, err)
	if archive.Count != 1 || archive.ID == "" || archive.Digest == "" {
		t.Fatalf("归档未绑定原操作：%+v", archive)
	}
	repeated, err := db.CreateAuditArchive(ctx, admin, input, storage, key)
	require(t, err)
	if repeated.ID != archive.ID || repeated.Digest != archive.Digest {
		t.Fatal("重复请求覆盖旧归档")
	}
	data, err := db.ReadGovernanceArchive(ctx, admin, archive.ID, storage)
	require(t, err)
	var signed struct {
		Payload   []byte `json:"payload_base64"`
		Signature []byte `json:"signature_base64"`
	}
	require(t, json.Unmarshal(data, &signed))
	if !ed25519.Verify(pub, signed.Payload, signed.Signature) || !strings.Contains(string(signed.Payload), "owned_query") {
		t.Fatal("归档签名或包含的原始操作无效")
	}
	if _, err := db.ReadGovernanceArchive(ctx, foreign, archive.ID, storage); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("跨租户归档下载未拒绝：%v", err)
	}
	if err := db.TenantTx(ctx, admin.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE governance_audit_archives SET digest=repeat('a',64) WHERE tenant_id=$1 AND id=$2`, admin.TenantID, archive.ID)
		return err
	}); err == nil {
		t.Fatal("平台角色可以更改归档摘要")
	}
	require(t, db.ChangeAuditHold(ctx, admin, archive.ID, 0, true, storage))
	_, err = f.Owner.Pool.Exec(ctx, `UPDATE governance_audit_archives SET expires_at=now()-interval '1 second' WHERE tenant_id=$1 AND id=$2`, admin.TenantID, archive.ID)
	require(t, err)
	require(t, db.CleanAuditArchives(ctx, admin.TenantID, storage))
	_, err = db.ReadGovernanceArchive(ctx, admin, archive.ID, storage)
	require(t, err)
	if err := db.ChangeAuditHold(ctx, admin, archive.ID, 0, false, storage); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("保全过期修订写入未拒绝：%v", err)
	}
	require(t, db.ChangeAuditHold(ctx, admin, archive.ID, 1, false, storage))
	require(t, db.CleanAuditArchives(ctx, admin.TenantID, storage))
	if _, err := db.ReadGovernanceArchive(ctx, admin, archive.ID, storage); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("解除保全后未清理到期归档：%v", err)
	}
}
