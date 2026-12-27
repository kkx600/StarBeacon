//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/geoip"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestResolveAddressesCombinesInventoryAndLocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, other, password := store.RandomID("it_addr_"), store.RandomID("it_addr_b_"), store.Token()
	for _, name := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, f.Owner, name, "地址归属验收", name, password, "admin"))
	}
	database, err := geoip.Open("../../deploy/production/geoip/ip2region_v4.xdb")
	require(t, err)
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, GeoIP: database}, tenant, password)
	foreign := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, other, password)
	object := func(kind, id, name string, active bool, data any) {
		raw, err := json.Marshal(data)
		require(t, err)
		_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO inventory_objects(tenant_id,kind,id,name,revision,active,data) VALUES($1,$2,$3,$4,1,$5,$6)`, tenant, kind, id, name, active, raw)
		require(t, err)
	}
	object("networks", "wide", "办公网", true, map[string]any{"prefix": "10.0.0.0/8"})
	object("networks", "narrow", "服务器区", true, map[string]any{"prefix": "10.1.2.0/24"})
	object("networks", "retired", "停用网段", false, map[string]any{"prefix": "10.1.2.0/28"})
	object("assets", "db", "数据库服务器", true, map[string]any{"interfaces": []any{map[string]any{"ips": []string{"10.1.2.3", "2001:db8::3"}}}})

	type result struct {
		Database bool `json:"database"`
		Items    []struct {
			Address  string
			Public   bool
			Location *geoip.Location
			Owner    *store.AddressOwner
		}
	}
	var got result
	client.request("POST", "/addresses/resolve", "", map[string]any{"addresses": []string{"10.1.2.3", "::ffff:10.1.2.3", "10.1.2.4", "10.9.9.9", "2001:db8::3", "192.168.1.1", "114.114.114.114"}}, &got, 200)
	names := map[string]string{"10.1.2.3": "数据库服务器", "10.1.2.4": "服务器区", "10.9.9.9": "办公网", "2001:db8::3": "数据库服务器", "192.168.1.1": "", "114.114.114.114": ""}
	if !got.Database || len(got.Items) != len(names) {
		t.Fatal("地址没有去重或归属地库未启用", got)
	}
	for _, item := range got.Items {
		owner := ""
		if item.Owner != nil {
			owner = item.Owner.Name
		}
		if want := names[item.Address]; owner != want || item.Public != (item.Address == "114.114.114.114") || (item.Location != nil) != item.Public {
			t.Errorf("%s 的归属不正确 %+v", item.Address, item)
		}
	}
	got = result{}
	foreign.request("POST", "/addresses/resolve", "", map[string]any{"addresses": []string{"10.1.2.3"}}, &got, 200)
	if got.Database || got.Items[0].Owner != nil {
		t.Fatal("其他租户看到了资产名称", got)
	}
	client.request("POST", "/addresses/resolve", "", map[string]any{"addresses": []string{"not-an-ip"}}, nil, 400)
	client.request("POST", "/addresses/resolve", "", map[string]any{"addresses": []string{}}, nil, 400)
}
