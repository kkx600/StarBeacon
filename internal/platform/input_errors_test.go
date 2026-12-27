package platform

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/outbound"
)

func TestInputErrorsNameTheField(t *testing.T) {
	role := governance.RoleChange{ID: "role_demo", Name: "值守", AccessProfile: model.AccessProfile{Permissions: []string{model.ObserveAccess}}}
	unnamed, empty, scoped, partial := role, role, role, role
	unnamed.Name, empty.Permissions = " 值守", nil
	scoped.AssetGroup, scoped.Permissions = "group_demo", []string{model.ObserveAccess, model.ExportAccess}
	partial.Permissions = []string{model.EvidenceAccess}
	source := intelligence.SourceSpec{Name: "情报", Owner: "安全组", License: "内部", Residency: "境内", Trust: "trusted", Sharing: "tenant", Format: intelligence.STIX}
	unowned, credential, endpoint := source, source, source
	unowned.Owner, credential.Username = "", "demo"
	endpoint.Endpoint, endpoint.Method, endpoint.Auth = "https://203.0.113.9/taxii/objects", "get", "none"
	muted := time.Now().Add(2 * 365 * 24 * time.Hour)
	channel := notify.Config{Name: "值班", Kind: "webhook", Severities: []string{"high"}, Endpoint: "https://203.0.113.9/hook"}
	silent, soon, late := channel, channel, channel
	silent.Severities, soon.EscalationSeconds, late.MutedUntil = nil, 5, &muted
	for want, c := range map[string]struct {
		write func(http.ResponseWriter, *http.Request, error)
		err   error
	}{
		"角色名称":         {governanceError, unnamed.Validate()},
		"至少选择一项权限":     {governanceError, empty.Validate()},
		"限定资产组的角色":     {governanceError, scoped.Validate()},
		"须同时包含查看资产":    {governanceError, partial.Validate()},
		"有效期须为":        {governanceError, governance.ServiceCreate{Name: "接口", Kind: "api", Scopes: []string{governance.ServiceAlerts}}.Validate()},
		"至少选择一项授权":     {governanceError, governance.ServiceCreate{Name: "接口", Kind: "api", Days: 30}.Validate()},
		"请核对身份":        {governanceError, governance.ErrInput},
		"维护人须为":        {intelError, unowned.Validate(outbound.Policy{}, "")},
		"不能填写认证信息":     {intelError, credential.Validate(outbound.Policy{}, "")},
		"/objects/ 结尾": {intelError, endpoint.Validate(outbound.Policy{Development: true}, "")},
		"请核对来源":        {intelError, intelligence.ErrInput},
		"至少选择一个告警级别":   {notificationFailure, silent.Validate(outbound.Policy{Development: true})},
		"升级时限须为":       {notificationFailure, soon.Validate(outbound.Policy{Development: true})},
		"最长为一年":        {notificationFailure, late.Validate(outbound.Policy{Development: true})},
		"通知渠道配置无效":     {notificationFailure, notify.ErrConfig},
		"目标地址无效":       {notificationFailure, outbound.ErrTarget},
	} {
		w := httptest.NewRecorder()
		c.write(w, httptest.NewRequest(http.MethodPost, "/", nil), c.err)
		if c.err == nil || w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Error("错误没有说明具体字段", want, c.err, w.Code, w.Body.String())
		}
	}
	if !errors.Is(empty.Validate(), governance.ErrInput) || !errors.Is(unowned.Validate(outbound.Policy{}, ""), intelligence.ErrInput) || !errors.Is(silent.Validate(outbound.Policy{}), notify.ErrConfig) {
		t.Error("带说明的错误丢失了原有类别")
	}
}
