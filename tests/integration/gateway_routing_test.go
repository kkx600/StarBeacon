//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/watchlist"
)

func (f *gatewayFixture) registerMirrorObserver() transport.SensorIdentity {
	f.t.Helper()
	id := transport.SensorIdentity{TenantID: f.id.TenantID, SensorID: "sensor_mirror_observer", RegistrationID: "registration_mirror"}
	_, err := f.db.Owner.Pool.Exec(f.ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,$2,'镜像观测采集器',$3,true)`,
		id.TenantID, id.SensorID, id.RegistrationID)
	require(f.t, err)
	f.heartbeatMirrorObserver(id)
	return id
}

func (f *gatewayFixture) heartbeatMirrorObserver(id transport.SensorIdentity) {
	f.t.Helper()
	require(f.t, f.db.Runtime.Heartbeat(f.ctx, id, model.HostHealth{ObservedAt: time.Now().UTC()}))
}

func (f *gatewayFixture) routePolicy(change gatewayblock.PolicyChange, observer transport.SensorIdentity, health gatewayblock.Health) gatewayblock.PolicyChange {
	change.Definition.SensorID, change.Definition.RegistrationID = observer.SensorID, observer.RegistrationID
	change.Definition.Executor = &gatewayblock.ExecutorBinding{
		SensorID: f.id.SensorID, RegistrationID: f.id.RegistrationID, ConfigSHA256: health.ConfigSHA256,
	}
	return change
}

func TestManagedGatewayBindsMirrorAuthorizationToRegisteredExecutor(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	scope := gatewayblock.Scope{Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		Destinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}
	f := newGatewayFixture(t, ctx, scope)
	observer := f.registerMirrorObserver()
	f.allowAutomatic()
	f.settings(true, 20)
	rule, review := f.policies(15)
	health := (gatewayblock.LocalConfig{Enabled: true, Scope: scope, ObserveInterface: "fixture-egress"}).Binding()
	rule = f.routePolicy(rule, observer, health)
	review = f.routePolicy(review, observer, health)
	rule.ExpectedRevision, review.ExpectedRevision = 1, 1
	const rulePath = "/gateway-block/policies/" + testRulePolicy
	f.heartbeat(&health)
	f.client.request("PUT", rulePath, "", rule, nil, 409)
	f.heartbeat(&health, gatewayblock.RevokeKind)
	foreign := rule
	foreignTarget := *foreign.Definition.Executor
	foreignTarget.SensorID = "sensor_other_tenant"
	foreignTarget.RegistrationID = "registration_other_tenant"
	inserted, err := f.db.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active,health,last_seen)
		SELECT t.id,$2,'其他租户网关',$3,true,s.health,s.last_seen FROM tenants t
		JOIN sensors s ON s.tenant_id=$1 AND s.id=$4 WHERE t.id<>$1 ORDER BY t.id LIMIT 1`,
		f.id.TenantID, foreignTarget.SensorID, foreignTarget.RegistrationID, f.id.SensorID)
	require(t, err)
	if inserted.RowsAffected() != 1 {
		t.Fatal("隔离租户的网关夹具未登记")
	}
	foreign.Definition.Executor = &foreignTarget
	f.client.request("PUT", rulePath, "", foreign, nil, 409)
	f.client.request("PUT", rulePath, "", rule, nil, 200)
	f.client.request("PUT", "/gateway-block/policies/"+testReviewPolicy, "", review, nil, 200)

	const source, dest = "192.0.2.12", "198.51.100.21"
	observe := func(sid, src, dst string, port uint16) model.Alert {
		f.heartbeatMirrorObserver(observer)
		a := f.observe(sid, src, dst, port)
		a.SensorID, a.RegistrationID = observer.SensorID, observer.RegistrationID
		return a
	}
	queue := func(a model.Alert) {
		t.Helper()
		require(t, f.db.Runtime.RecordGatewayBlockMatches(ctx, observer.TenantID, []model.Alert{a}))
		row := f.gatewayRecord(a.EventID)
		if row.SensorID != observer.SensorID || row.RegistrationID != observer.RegistrationID || row.Executor == nil ||
			*row.Executor != *rule.Definition.Executor || row.State != "pending" {
			t.Fatal("请求未分别冻结观测端和执行端", row)
		}
	}
	for _, guarded := range []struct {
		id          transport.SensorIdentity
		name        string
		value       string
		source, dst string
	}{
		{f.id, "executor_protection", "192.0.2.44", "192.0.2.44", dest},
		{observer, "observer_protection", "198.51.100.42", source, "198.51.100.42"},
	} {
		list := watchlistInput(guarded.name)
		list.Definition.Sensors = []watchlist.Sensor{{SensorID: guarded.id.SensorID, RegistrationID: guarded.id.RegistrationID}}
		list.Definition.Values = []string{guarded.value}
		f.client.request("POST", "/watchlists", list.ID, list, nil, 200)
		a := observe("1003340", guarded.source, guarded.dst, 43110)
		queue(a)
		f.blocked(a.EventID, "protected_endpoint")
	}
	a := observe("1003340", source, dest, 43120)
	queue(a)
	changed := (gatewayblock.LocalConfig{Enabled: true, Scope: scope, ObserveInterface: "changed-egress"}).Binding()
	f.heartbeat(&changed, gatewayblock.RevokeKind)
	f.blocked(a.EventID, "executor_changed")
	f.heartbeat(&health, gatewayblock.RevokeKind)

	a = observe("1003340", source, dest, 43121)
	queue(a)
	_, err = f.db.Owner.Pool.Exec(ctx, `UPDATE sensors SET active=false WHERE tenant_id=$1 AND id=$2`, observer.TenantID, observer.SensorID)
	require(t, err)
	f.blocked(a.EventID, "mirror_observer_inactive")
	_, err = f.db.Owner.Pool.Exec(ctx, `UPDATE sensors SET active=true WHERE tenant_id=$1 AND id=$2`, observer.TenantID, observer.SensorID)
	require(t, err)

	a = observe("1003341", source, dest, 43122)
	f.indexAlerts(a)
	f.refreshAlerts()
	request := f.assessment(a, 0, "confirmed")
	request.PolicyRevision = 2
	var registered gatewayblock.Request
	f.client.request("POST", "/alerts/"+a.EventID+"/gateway-blocks", "mirror_gateway_review", request, &registered, 202)
	if registered.SensorID != observer.SensorID || registered.Executor == nil || *registered.Executor != *review.Definition.Executor {
		t.Fatal("研判请求丢失执行网关绑定", registered)
	}
	passive, err := f.db.Runtime.NextGatewayBlock(ctx, observer, f.signer)
	require(t, err)
	if passive != nil {
		t.Fatal("镜像观测端收到了执行任务")
	}
	delivery := f.next()
	command, action := f.command(delivery, gatewayblock.Review)
	if action.EventID != a.EventID || action.ConfigSHA256 != health.ConfigSHA256 || !action.Observe ||
		command.SensorID != f.id.SensorID || !action.LeaseUntil.After(command.ExpiresAt) {
		t.Fatal("签名任务没有绑定执行端、限制和原事件", command.Kind, action)
	}
	if _, err := control.Decode(delivery.Command, delivery.Signature, f.signer.Public().(ed25519.PublicKey),
		observer.TenantID, observer.SensorID, observer.RegistrationID, time.Now().UTC()); err == nil {
		t.Fatal("镜像端能够接受执行网关的签名任务")
	}
	f.peer.request("GET", "/gateway-block/requests/"+registered.ID, "", nil, nil, 404)
}
