package response

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestIsolationCommandAndReceiptBindTypedLease(t *testing.T) {
	now := time.Now().UTC()
	asset := AssetRef{AssetID: "asset_bound", AssetRevision: 3}
	hash := strings.Repeat("a", 64)
	request := Request{Kind: IsolateKind, Confirmed: true, Intent: Intent{ConnectorID: "connector_edr", ConfigSHA256: hash, TTLSeconds: 30, Reason: "人工确认", Asset: &asset}}
	encode := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := encode(request)
	if r, err := ReadRequest(raw); err != nil || r.Asset == nil || *r.Asset != asset {
		t.Fatal("合法终端提交解析失败", r, err)
	}
	for _, mutate := range []func(*Request){
		func(v *Request) { v.Confirmed = false },
		func(v *Request) { v.Kind = "response.block" },
		func(v *Request) { v.TargetIP = "192.0.2.10" },
		func(v *Request) { v.TTLSeconds = 29 },
		func(v *Request) { v.OriginalTaskID = "task_earlier" },
		func(v *Request) { v.Asset = &AssetRef{AssetID: asset.AssetID} },
		func(v *Request) { v.Asset = nil },
		func(v *Request) { v.Kind = ReleaseKind },
	} {
		malformed := request
		mutate(&malformed)
		if _, err := ReadRequest(encode(malformed)); !errors.Is(err, ErrInput) {
			t.Fatal("无效的终端授权被接受", malformed, err)
		}
	}
	for _, field := range []string{`"host_id":"foreign"`, `"asset_id":"asset_other"`} {
		v := append(append([]byte("{"+field+","), raw[1:]...), ' ')
		if _, err := ReadRequest(v); !errors.Is(err, ErrInput) {
			t.Fatal("请求可偷换终端或在错误层级指定目标", field)
		}
	}
	action := Action{SchemaVersion: ActionSchema, ConnectorID: request.ConnectorID, ConfigSHA256: hash,
		DeviceID: "device_edr", LeaseID: "task_lease", OwnerSHA256: hash, RequestedAt: now, ExpiresAt: now.Add(30 * time.Second),
		Reason: request.Reason, Host: &HostTarget{AssetRef: asset, HostID: "terminal_owned", Addresses: []string{"192.0.2.10", "2001:db8::1"}}}
	frozen, err := ReadAction(encode(action))
	if err != nil || !frozen.Equal(action) || frozen.ReadKind() != IsolationReadKind || !frozen.Matches(ReleaseKind) || frozen.Matches("response.read") {
		t.Fatal("签名隔离和回读类型未匹配", frozen, err)
	}
	for _, addresses := range [][]string{nil, {"192.0.2.10", "192.0.2.10"}, {"2001:db8::1", "192.0.2.10"}, {"127.0.0.1"}, {"::ffff:192.0.2.10"}, make([]string, 33)} {
		v := *action.Host
		v.Addresses = addresses
		if v.Valid() {
			t.Fatal("接受未排序、重复或越界地址", addresses)
		}
	}
	mixed := action
	mixed.TargetIP = action.Host.Addresses[0]
	if _, err := ReadAction(encode(mixed)); !errors.Is(err, ErrInput) {
		t.Fatal("混合 IP 和终端的签名载荷未拒绝", err)
	}
	lease := Lease{SchemaVersion: LeaseSchema, DeviceID: action.DeviceID, LeaseID: action.LeaseID, OwnerSHA256: hash,
		HostID: action.Host.HostID, ExpiresAt: action.ExpiresAt, State: "active", ObservedAt: now}
	proof := Result{SchemaVersion: "response.result.v1", ConnectorID: action.ConnectorID, ConfigSHA256: hash, Verified: true, Observation: lease, Effect: "not_observed"}
	if _, err := ReadResult(encode(proof), action, IsolateKind, now); err != nil {
		t.Fatal("合法租约未确认", err)
	}
	for _, kind := range []string{"response.read", ReleaseKind, "diagnostics"} {
		if _, err := ReadResult(encode(proof), action, kind, now); !errors.Is(err, ErrUnknown) {
			t.Fatal("回读状态或任务类型违规", kind, err)
		}
	}
	for _, mutate := range []func(*Lease){
		func(v *Lease) { v.HostID = "host_other" }, func(v *Lease) { v.HostID = "" },
		func(v *Lease) { v.ExpiresAt = v.ExpiresAt.Add(time.Minute) }, func(v *Lease) { v.TargetIP = "192.0.2.10" },
		func(v *Lease) { v.State = "expired" }, func(v *Lease) { v.ObservedAt = now.Add(-time.Minute) },
	} {
		v := proof
		mutate(&v.Observation)
		if _, err := ReadResult(encode(v), action, IsolationReadKind, now); !errors.Is(err, ErrUnknown) {
			t.Fatal("错误终端、地址、期限或过时回读通过检查", v)
		}
	}
	proof.Observation.State, proof.Observation.ObservedAt = "expired", action.ExpiresAt
	if _, err := ReadResult(encode(proof), action, ReleaseKind, action.ExpiresAt); err != nil {
		t.Fatal("到期后的独立回读未被接受", err)
	}
}

func TestIsolationLocalPolicyAndConnectorCapabilities(t *testing.T) {
	policy := HostPolicy{AllowedHosts: []string{"allowed", "protected"}, ProtectedHosts: []string{"protected", "vip"}}
	if !policy.Valid() || !policy.Allows("allowed") || policy.Allows("protected") || policy.Allows("other") {
		t.Fatal("保护名单没有在允许范围前生效")
	}
	for _, invalid := range []HostPolicy{{}, {AllowedHosts: []string{"UPPER"}}, {AllowedHosts: []string{"same", "same"}}, {AllowedHosts: []string{"allowed"}, ProtectedHosts: []string{"x", "x"}}, {AllowedHosts: make([]string, 257)}} {
		if invalid.Valid() {
			t.Fatal("无效本地隔离边界", invalid)
		}
	}
	for _, tc := range []struct {
		capabilities []string
		kinds        []string
	}{
		{nil, []string{"response.block", "response.read", "response.revoke"}},
		{[]string{"isolate"}, []string{IsolateKind, IsolationReadKind, ReleaseKind}},
		{[]string{"block", "isolate"}, []string{"response.block", "response.read", "response.revoke", IsolateKind, IsolationReadKind, ReleaseKind}},
	} {
		health := Health{Capabilities: tc.capabilities}
		for _, kind := range []string{"response.block", "response.read", "response.revoke", IsolateKind, IsolationReadKind, ReleaseKind, "diagnostics"} {
			if health.Supports(kind) != slices.Contains(tc.kinds, kind) {
				t.Fatal("连接器广告混淆两类动作", tc.capabilities, kind)
			}
		}
	}
}
