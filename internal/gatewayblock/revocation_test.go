package gatewayblock

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRevocationAcceptsOnlyOwnedFlowWithIndependentReadback(t *testing.T) {
	config := testLocal()
	path := filepath.Join(t.TempDir(), "gateway.json")
	body, _ := json.Marshal(config)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	flow := testFlow("10.203.35.3", "10.203.36.3", "tcp")
	now := time.Now().UTC()
	v := Revocation{OriginalTaskID: "task_owned", ConfigSHA256: config.Binding().ConfigSHA256, Flow: flow, LeaseUntil: now.Add(18 * time.Second)}
	body, _ = json.Marshal(v)
	if got, err := ReadRevocation(body, now, now.Add(DispatchWindow)); err != nil || got != v {
		t.Fatal("有效撤销命令未通过", err, got)
	}
	for _, raw := range []string{"{}", string(body[:len(body)-1]) + `,"other":1}`, strings.ReplaceAll(string(body), "task_owned", "invalid/id")} {
		if _, err := ReadRevocation([]byte(raw), now, now.Add(time.Second)); !errors.Is(err, ErrInput) {
			t.Fatal("不完整或越界的撤销命令通过", raw, err)
		}
	}
	if _, err := ReadRevocation(body, now, now.Add(5*time.Second)); !errors.Is(err, ErrInput) {
		t.Fatal("过长的撤销命令通过", err)
	}
	owner := v.OriginalTaskID
	expires := 9
	badSet, retain := false, false
	writes := 0
	s := &Service{path: path, nft: func(_ context.Context, args ...string) ([]byte, error) {
		switch strings.Join(args[:4], " ") {
		case "-j -n list set":
			if badSet {
				return nil, errors.New("读取失败")
			}
			set := map[string]any{"family": "inet", "table": table, "name": flow.setName(), "flags": []string{"timeout"}}
			if owner != "" {
				set["elem"] = []any{map[string]any{"elem": map[string]any{"comment": owner, "timeout": 12, "expires": expires,
					"val": map[string]any{"concat": []any{flow.SourceIP, flow.SourcePort, flow.DestinationIP, flow.DestinationPort}}}}}
			}
			return json.Marshal(map[string]any{"nftables": []any{map[string]any{"set": set}}})
		case "delete element inet starbeacon_gateway":
			writes++
			if args[4] != flow.setName() || args[6] != flow.tuple() {
				t.Fatal("执行范围超出原条目", args)
			}
			if !retain {
				owner = ""
			}
			return nil, errors.New("模拟写入确认丢失")
		default:
			t.Fatal("意外防火墙操作", args)
			return nil, nil
		}
	}}
	owner = "task_other"
	if _, code, err := s.Revoke(t.Context(), v, now.Add(DispatchWindow)); !errors.Is(err, ErrUnknown) || code != "result_unknown" || writes != 0 {
		t.Fatal("其他任务的规则被解除", code, err, writes)
	}
	owner, retain = v.OriginalTaskID, true
	if _, _, err := s.Revoke(t.Context(), v, now.Add(DispatchWindow)); !errors.Is(err, ErrUnknown) || writes != 1 {
		t.Fatal("独立读回仍有原条目，却确认了解除", err, writes)
	}
	retain = false
	got, _, err := s.Revoke(t.Context(), v, now.Add(DispatchWindow))
	if err != nil || got.State != "revoked" || writes != 2 {
		t.Fatal("独立读回未确认已解除", got, err, writes)
	}
	receipt, _ := json.Marshal(got)
	if _, err := ReadRevocationResult(receipt, v, now, now.Add(DispatchWindow), time.Now().UTC()); err != nil {
		t.Fatal("拒绝了有效撤销回执", err)
	}
	got.OriginalTaskID = "task_wrong"
	receipt, _ = json.Marshal(got)
	if _, err := ReadRevocationResult(receipt, v, now, now.Add(DispatchWindow), time.Now().UTC()); !errors.Is(err, ErrUnknown) {
		t.Fatal("接受了其他任务的回执", err)
	}
	saved := v
	saved.LeaseUntil = now.Add(-time.Second)
	if result, _, err := s.Revoke(t.Context(), saved, now.Add(DispatchWindow)); err != nil || result.State != "expired" || writes != 2 {
		t.Fatal("未能区分已过期的原条目", result, err)
	}
	saved.VerifyExpired = true
	body, _ = json.Marshal(saved)
	if _, err := ReadRevocation(body, now, now.Add(DispatchWindow)); err != nil {
		t.Fatal("拒绝了原租约的到期核对", err)
	}
	owner = v.OriginalTaskID
	if _, _, err := s.Revoke(t.Context(), saved, now.Add(DispatchWindow)); !errors.Is(err, ErrUnknown) || writes != 2 {
		t.Fatal("只读核对尝试变更仍存在的条目", err, writes)
	}
	owner = ""
	got, _, err = s.Revoke(t.Context(), saved, now.Add(DispatchWindow))
	if err != nil || got.State != "expired" || writes != 2 {
		t.Fatal("独立读取未保存到期确认", err)
	}
	got.VerifyExpired = false
	receipt, _ = json.Marshal(got)
	if _, err := ReadRevocationResult(receipt, saved, now, now.Add(DispatchWindow), time.Now().UTC()); !errors.Is(err, ErrUnknown) {
		t.Fatal("未经核对的回执替换了只读核对结果", err)
	}
	badSet = true
	if _, _, err := s.Revoke(t.Context(), v, now.Add(DispatchWindow)); !errors.Is(err, ErrUnknown) || writes != 2 {
		t.Fatal("读取失败不能证明条目已解除", err)
	}
	var missing *Service
	if _, _, err := missing.Revoke(t.Context(), v, now.Add(DispatchWindow)); !errors.Is(err, ErrUnavailable) {
		t.Fatal("未配置的网关可以执行", err)
	}
}
