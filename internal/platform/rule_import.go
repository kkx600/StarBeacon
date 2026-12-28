package platform

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/kkx600/StarBeacon/internal/store"
)

// 超过在线编辑上限的规则包只返回开头部分，全文通过下载取得。
type rulePackageView struct {
	store.RulePackage
	Bytes   int    `json:"bytes"`
	Rules   int    `json:"rules"`
	Preview string `json:"preview,omitempty"`
}

func viewRulePackage(v store.RulePackage) rulePackageView {
	if v.Builtin {
		return rulePackageView{RulePackage: v, Rules: v.Rules}
	}
	out := rulePackageView{RulePackage: v, Bytes: len(v.Text), Rules: control.RuleCount(v.Text)}
	if len(v.Text) > control.MaxInlineRules {
		out.Preview, out.Text = v.Text[:64<<10], ""
		out.Preview = out.Preview[:strings.LastIndexByte(out.Preview, '\n')+1]
	}
	return out
}

func (a *API) rulePackageText(w http.ResponseWriter, r *http.Request) {
	revision, err := strconv.ParseInt(r.PathValue("revision"), 10, 64)
	if err != nil || revision < 1 || !contract.ValidID(r.PathValue("id")) || r.URL.RawQuery != "" {
		httpapi.Fail(w, r, 400, "invalid_revision", "规则修订号无效")
		return
	}
	v, err := a.DB.RulePackage(r.Context(), httpapi.Principal(r).TenantID, r.PathValue("id"), revision)
	if err != nil {
		operationError(w, r, err)
		return
	}
	if v.Builtin {
		builtinRulesHidden(w, r)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-r%d.rules"`, v.ID, v.Revision))
	w.Header().Set("Content-Length", strconv.Itoa(len(v.Text)))
	_, _ = io.WriteString(w, v.Text)
}

func (a *API) importRulePackage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id, name := q.Get("id"), strings.TrimSpace(q.Get("name"))
	expected, err := strconv.ParseInt(q.Get("expected_revision"), 10, 64)
	filename, nameErr := url.PathUnescape(r.Header.Get("X-Filename"))
	if id == "" && expected == 0 {
		id = store.RandomID("rules_")
	}
	if err != nil || expected < 0 || nameErr != nil || !contract.ValidID(id) || len([]rune(name)) < 1 || len([]rune(name)) > 128 {
		httpapi.Fail(w, r, 400, "invalid_package", "规则包名称、身份或修订无效")
		return
	}
	if r.Header.Get("Content-Type") != "application/octet-stream" {
		httpapi.Fail(w, r, 400, "invalid_request", "规则文件上传要求 application/octet-stream")
		return
	}
	connection := http.NewResponseController(w)
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Minute))
	_ = connection.SetWriteDeadline(time.Now().Add(6 * time.Minute))
	report, err := store.ReadRuleImport(filename, http.MaxBytesReader(w, r.Body, 64<<20))
	if err != nil {
		httpapi.Fail(w, r, 400, "invalid_rule_file", store.ErrRuleImport.Error())
		return
	}
	v, err := a.DB.SaveRulePackage(r.Context(), httpapi.Principal(r), id, name, report.Text, expected, httpapi.RequestID(r))
	if err != nil {
		rulePackageFailure(w, r, err)
		return
	}
	httpapi.JSON(w, 201, struct {
		Package rulePackageView `json:"package"`
		*store.RuleImport
	}{viewRulePackage(v), report})
}

func rulePackageFailure(w http.ResponseWriter, r *http.Request, e error) {
	if errors.Is(e, store.ErrBuiltinRules) {
		builtinRulesHidden(w, r)
		return
	}
	if errors.Is(e, rulepolicy.ErrPolicy) {
		httpapi.Fail(w, r, 400, "invalid_rule_exception", "现有规则例外需通过告警例外入口修改")
		return
	}
	if errors.Is(e, store.ErrRuleSIDConflict) || errors.Is(e, rulegen.ErrOutput) {
		generationFailure(w, r, e)
		return
	}
	operationError(w, r, e)
}
