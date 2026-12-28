package platform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/upgrade"
	"github.com/kkx600/StarBeacon/internal/upgradeapi"
)

func TestUpgradeOutcomeFollowsRequestIDAndRefusals(t *testing.T) {
	submitted := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	item := func(id, phase, message string, started time.Time) upgrade.Operation {
		return upgrade.Operation{ID: id, Phase: phase, Message: message, Started: started}
	}
	own := func(phase string) *upgrade.Operation {
		o := item("upgrade_own", phase, "启动原版本失败", submitted)
		return &o
	}
	for _, tc := range []struct {
		name, state, message string
		view                 upgradeapi.View
	}{
		{"等待主机处理", "running", "", upgradeapi.View{Pending: true}},
		{"正在执行", "running", "starting", upgradeapi.View{Active: own("starting")}},
		{"需要人工处理", "failed", "启动原版本失败", upgradeapi.View{Active: own(upgrade.PhaseStuck)}},
		{"完成", "done", "", upgradeapi.View{History: []upgrade.Operation{item("other_request", upgrade.PhaseFailed, "", submitted), item("upgrade_own", upgrade.PhaseDone, "", submitted)}}},
		{"自行还原", "failed", "没有正常运行", upgradeapi.View{History: []upgrade.Operation{item("upgrade_own", upgrade.PhaseRestored, "没有正常运行", submitted)}}},
		{"主机拒绝", "failed", "签名不受信任", upgradeapi.View{History: []upgrade.Operation{item("refused_1", upgrade.PhaseFailed, "签名不受信任", submitted.Add(time.Second))}}},
		{"以前的拒绝记录", "missing", "", upgradeapi.View{History: []upgrade.Operation{item("refused_1", upgrade.PhaseFailed, "签名不受信任", submitted.Add(-time.Hour))}}},
		{"没有记录", "missing", "", upgradeapi.View{}},
	} {
		if state, message, _ := upgradeOutcome(tc.view, "upgrade_own", submitted); state != tc.state || message != tc.message {
			t.Error(tc.name, state, message)
		}
	}
}

func TestUpgradeRolloutRequestsAreCheckedBeforeStorage(t *testing.T) {
	a := &API{}
	valid := `{"id":"upgrade_1","spec":{"name":"升级","product":"engine","sensors":["a"],"auto_rollback":true,"canary_count":1,"batch_size":1,"observation_seconds":30,"timeout_seconds":300}}`
	for _, tc := range []struct {
		name, method, id, target, body string
		handler                        http.HandlerFunc
		want                           int
	}{
		{"目录参数", "GET", "", "/?unknown=1", "", a.upgradeRollouts, 400}, {"目录游标", "GET", "", "/?cursor=/", "", a.upgradeRollouts, 400}, {"目录", "GET", "", "/", "", a.upgradeRollouts, 503},
		{"明细编号", "GET", "/", "/", "", a.upgradeRollout, 400}, {"明细", "GET", "upgrade_1", "/", "", a.upgradeRollout, 503},
		{"创建内容", "POST", "", "/", `{"id":"upgrade_1"}`, a.createUpgradeRollout, 400}, {"多余字段", "POST", "", "/", strings.Replace(valid, `"id"`, `"force":true,"id"`, 1), a.createUpgradeRollout, 400}, {"创建", "POST", "", "/", valid, a.createUpgradeRollout, 503},
		{"停止原因", "POST", "upgrade_1", "/", `{"reason":""}`, a.stopUpgradeRollout, 400}, {"停止", "POST", "upgrade_1", "/", `{"reason":"维护"}`, a.stopUpgradeRollout, 503},
	} {
		r := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("id", tc.id)
		w := httptest.NewRecorder()
		if tc.handler(w, r); w.Code != tc.want {
			t.Error(tc.name, w.Code, w.Body.String())
		}
	}
}
