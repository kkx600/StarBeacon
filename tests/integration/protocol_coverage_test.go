//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/protocolcap"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestProtocolCoverageAcrossSitesAndTenants(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	db := newIsolatedDatabase(t, ctx)
	tenant, foreign, password := store.RandomID("it_cover_"), store.RandomID("it_cover_"), store.Token()
	for _, id := range []string{tenant, foreign} {
		require(t, admin.Bootstrap(ctx, db.Owner, id, "协议汇总夹具", id, password, "admin"))
	}
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "协议汇总夹具", tenant+"_viewer", password, "viewer"))
	observed := func(version, modbus string) *protocolcap.Report {
		names, configuration := []string{"http", "modbus"}, []byte("app-layer:\n  protocols:\n    http:\n      enabled: yes\n    modbus:\n      enabled: "+modbus+"\n")
		config, err := protocolcap.Configuration(configuration)
		require(t, err)
		report := protocolcap.Build(protocolcap.Report{ObservedAt: time.Now().UTC(), Source: "managed_configuration", CaptureActive: true, EngineVersion: version,
			EngineSHA256: store.Hash("engine"), ConfigSHA256: store.Hash(modbus)}, names, config, true)
		require(t, report.Validate())
		return &report
	}
	add := func(owner, id, site string, active bool, report *protocolcap.Report) {
		health, err := json.Marshal(model.HostHealth{ProtocolCapabilities: report})
		require(t, err)
		_, err = db.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,health,last_seen,active,site) VALUES($1,$2,$2,$3,$4,now(),$5,$6)`, owner, id, "reg_"+id, health, active, site)
		require(t, err)
	}
	add(tenant, "probe_a", "总部", true, observed("8.0.7", "yes"))
	add(tenant, "probe_b", "总部", true, observed("8.0.9", "no"))
	add(tenant, "probe_c", "分支", true, observed("8.0.9", "yes"))
	add(tenant, "probe_old", "分支", true, nil)
	add(tenant, "probe_off", "分支", false, observed("8.0.9", "no"))
	add(foreign, "probe_foreign", "总部", true, observed("8.0.9", "no"))
	_, err := db.Owner.Pool.Exec(ctx, `INSERT INTO protocol_qualifications(tenant_id,sensor_id,registration_id,task_id,protocol,scenario,engine_sha256,config_sha256,profile_sha256,evidence,created_by,expires_at)
		VALUES($1,'probe_a','reg_probe_a','task_now','modbus','normal',$2,$3,$4,'{}','owner',now()+interval '1 day'),
		($1,'probe_c','reg_probe_c','task_old','modbus','normal',$2,$4,$4,'{}','owner',now()+interval '1 day')`, tenant, store.Hash("engine"), store.Hash("yes"), store.Hash("other"))
	require(t, err)
	client := authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime}, tenant+"_viewer", password)
	read := func(query string) (page store.ProtocolCoverage, modbus store.ProtocolCoverageRow) {
		client.request("GET", "/protocol-coverage"+query, "", nil, &page, 200)
		for _, row := range page.Protocols {
			if row.Protocol == "modbus" {
				modbus = row
			}
		}
		return page, modbus
	}
	page, modbus := read("")
	if page.Sensors != 4 || page.Observed != 3 || len(page.Unobserved) != 1 || page.Unobserved[0].Code != "not_reported" || len(page.Versions) != 2 || page.Versions[0].Version != "8.0.9" || page.Versions[0].Sensors != 2 || page.Members != nil {
		t.Fatalf("汇总范围不正确 %+v", page)
	}
	if modbus.Recognition["disabled"] != 1 || modbus.Verified != 1 || modbus.Missing != 0 {
		t.Fatalf("协议状态计数不正确 %+v", modbus)
	}
	for _, row := range page.Protocols {
		total := row.Missing
		for _, count := range row.Recognition {
			total += count
		}
		if total != page.Observed {
			t.Fatal("各状态之和与已核实探针数不一致", row)
		}
	}
	page, _ = read("?site=%E5%88%86%E6%94%AF&protocol=modbus")
	if page.Sensors != 2 || page.Observed != 1 || len(page.Members) != 1 || page.Members[0].ID != "probe_c" || page.Members[0].Verified || page.Members[0].Recognition == "disabled" {
		t.Fatalf("按站点筛选不正确 %+v", page)
	}
	page, modbus = read("?engine_version=8.0.7&group_id=ungrouped")
	if page.Sensors != 1 || page.Observed != 1 || modbus.Recognition["disabled"] != 0 || len(page.Versions) != 2 {
		t.Fatalf("按版本筛选不正确 %+v", page)
	}
	if page, _ = read("?group_id=group_missing"); page.Sensors != 0 || page.ObservedAt.IsZero() {
		t.Fatalf("没有匹配的探针时应返回空汇总 %+v", page)
	}
	for _, query := range []string{"?protocol=BAD", "?group_id=/", "?unknown=1", "?site=a&site=b"} {
		client.request("GET", "/protocol-coverage"+query, "", nil, nil, 400)
	}
}
