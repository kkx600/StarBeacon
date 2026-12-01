package inventory

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestAssetLifecycleAndOrganizationValidation(t *testing.T) {
	const old = `{"name":"终端","active":true,"network_domain":"办公","criticality":"normal","interfaces":[]}`
	asset, err := Validate("assets", json.RawMessage(old))
	if err != nil {
		t.Fatal(err)
	}
	var a Asset
	if err := json.Unmarshal(asset.Data, &a); err != nil {
		t.Fatal(err)
	}
	if a.Phase() != InUse {
		t.Fatal("旧的启用资产应处于在用状态")
	}
	a.Lifecycle, err = a.Transition("maintain")
	if err != nil || a.Phase() != Maintenance || !a.Active {
		t.Fatal("维护仍需保留资产归属", a, err)
	}
	if _, err = a.Transition("maintain"); !errors.Is(err, ErrLifecycle) {
		t.Fatal("维护中不得重复进入维护", err)
	}
	a.Lifecycle, err = a.Transition("retire")
	a.Active = false
	if err != nil || a.Phase() != Retired {
		t.Fatal("维护资产应允许退役", a, err)
	}
	if next, err := a.Transition("restore"); next != InUse || err != nil {
		t.Fatal("退役资产应恢复为在用", next, err)
	}
	a.BusinessID = "business_unknown_parent"
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Validate("assets", raw); !errors.Is(err, ErrLifecycle) {
		t.Fatal("业务系统归属必须保留组织", err)
	}
}

func TestDynamicGroupNormalizesDomainQualifiedCIDRAndMACQuality(t *testing.T) {
	rule := GroupRule{Prefix: "192.0.2.22/24", Tags: []string{"生产", "关键"}}
	if err := rule.Normalize(); !errors.Is(err, ErrGroupRule) {
		t.Fatal("地址范围没有观测域", err)
	}
	rule.NetworkDomain = "生产网"
	if err := rule.Normalize(); err != nil || rule.Prefix != "192.0.2.0/24" {
		t.Fatal("网段和标签条件没有形成规范规则", rule, err)
	}
	if MACQuality("02:00:00:00:00:01", false) != "locally_administered" || MACQuality("00:11:22:33:44:55", true) != "shared" ||
		MACQuality("00:00:00:00:00:00", false) != "unknown" {
		t.Fatal("地址线索的质量标记错误")
	}
}
