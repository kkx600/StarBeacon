//go:build integration

package integration

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
)

// 使用同一跨组案件的两个真实授权会话。渲染服务夹具记录后端交付的 HTML，下载仍走生产入口。
func verifyScopedRiskReport(t *testing.T, f *isolatedDatabase, api *platform.API, owner model.Principal, admin *liveHTTP, readers []*liveHTTP, window analytics.Window, receiptA, receiptB, privateRef string) func() {
	t.Helper()
	ctx := t.Context()
	const pdf = "%PDF-1.7\n%%EOF"
	documents := make(chan string, 1)
	renderer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file, _, err := r.FormFile("files")
		if err != nil {
			http.Error(w, "报告输入无效", 400)
			return
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, 1<<20))
		if err != nil {
			http.Error(w, "报告读取失败", 500)
			return
		}
		documents <- string(data)
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = io.WriteString(w, pdf)
	}))
	t.Cleanup(renderer.Close)
	var err error
	api.ReportRenderer, err = assistant.NewReportRenderer(renderer.URL)
	require(t, err)
	loginRole := func(role string) *liveHTTP {
		t.Helper()
		member, password := governanceMember(t, ctx, f.Owner, owner, role+"_"+owner.TenantID)
		require(t, f.Runtime.AssignGovernanceRole(ctx, owner, governance.Assignment{UserID: member.ID, RoleID: role, ExpectedRevision: member.Revision}))
		return authenticatedFaultHTTP(t, ctx, f.Runtime, api, member.Username, password)
	}
	auditor := loginRole(governance.Auditor)
	// 追加 21 条同分事件验证 PDF 截止位置。之后删掉夹具事件，核对旧报告不受源记录变化影响。
	_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO incidents(tenant_id,id,revision,state,severity,record,created_at,expires_at)
	 SELECT i.tenant_id,k.id,i.revision,i.state,i.severity,jsonb_set(i.record,'{id}',to_jsonb(k.id)),i.created_at,i.expires_at
	 FROM incidents i CROSS JOIN (SELECT 'zz_pdf_'||lpad(n::text,2,'0') AS id FROM generate_series(1,21)n) k WHERE i.tenant_id=$1 AND i.id='case_cross'`, owner.TenantID)
	require(t, err)
	var job assistant.Job
	in := assistant.Request{Kind: "topic", Title: "授权评分验收", Timezone: "UTC", Window: window}
	admin.request("POST", "/analysis/jobs", "report_scope", in, &job, 202)
	var duplicate assistant.Job
	admin.request("POST", "/analysis/jobs", "report_scope", in, &duplicate, 200)
	if job.ID == "" || duplicate.ID != job.ID {
		t.Fatal("报告重试没有返回原记录")
	}
	path := "/analysis/jobs/" + job.ID
	readers[0].request("GET", path+"/report", "", nil, nil, 404)
	for i, action := range []string{"submit", "approve", "publish"} {
		admin.request("POST", path+"/publication", "", store.ReportPublicationChange{Action: action, ExpectedRevision: int64(i)}, nil, 200)
	}
	var stored int
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT jsonb_array_length(receipts) FROM report_risk_snapshots WHERE tenant_id=$1 AND report_id=$2 AND group_id='group_a'`, owner.TenantID, job.ID).Scan(&stored))
	if stored != 22 {
		t.Fatalf("只保存了 %d 条评分回执", stored)
	}
	removed, err := f.Owner.Pool.Exec(ctx, `DELETE FROM incidents WHERE tenant_id=$1
	 AND id IN (SELECT 'zz_pdf_'||lpad(n::text,2,'0') FROM generate_series(1,21) n)`, owner.TenantID)
	require(t, err)
	if removed.RowsAffected() != 21 {
		t.Fatalf("应删除 21 条夹具事件，实际删除 %d 条", removed.RowsAffected())
	}
	download := func(c *liveHTTP) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", c.origin+c.prefix+path+"/report", nil)
		require(t, err)
		r, err := c.client.Do(req)
		require(t, err)
		body, err := io.ReadAll(r.Body)
		require(t, err)
		require(t, r.Body.Close())
		if r.StatusCode != 200 || r.Header.Get("Content-Type") != "application/pdf" || !strings.Contains(r.Header.Get("Content-Disposition"), "attachment") || !bytes.Equal(body, []byte(pdf)) {
			t.Fatalf("报告下载未成功，HTTP %d", r.StatusCode)
		}
		return <-documents
	}
	a, b := download(readers[0]), download(readers[1])
	if !strings.Contains(a, "仅有关联告警</td><td>1</td>") || !strings.Contains(a, "已核实影响</td><td>0</td>") || !strings.Contains(a, "（asset_group_a）") || strings.Contains(a, "（asset_group_b）") ||
		!strings.Contains(b, "已核实影响</td><td>1</td>") || !strings.Contains(b, "仅有关联告警</td><td>0</td>") || !strings.Contains(b, "（asset_group_b）") || strings.Contains(b, "（asset_group_a）") {
		t.Fatal("组内报告没有分开已核实影响与仅有关联告警，或收录了组外资产")
	}
	if !strings.Contains(a, "已观测 · 高风险") || !strings.Contains(b, "已观测 · 高风险") || strings.Contains(a, "期末前 24 小时的告警来源") || strings.Contains(b, "期末前 24 小时的告警来源") || !strings.Contains(a, receiptA) || strings.Contains(a, privateRef) || strings.Contains(a, receiptB) || !strings.Contains(a, "证据不足 <strong>22</strong>") || !strings.Contains(a, "48–83 分") || !strings.Contains(b, receiptB) || !strings.Contains(b, "高风险 <strong>22</strong>") || strings.Contains(b, receiptA) {
		t.Fatal("两个组的评分与已核实回执不符")
	}
	for _, html := range []string{a, b} {
		if !strings.Contains(html, "展开 <strong>20</strong> 条") || strings.Count(html, "评分回执 ") != 20 || !strings.Contains(html, "zz_pdf_19") || strings.Contains(html, "zz_pdf_20") || strings.Contains(html, "alerts.total") {
			t.Fatal("组内报告的前 20 条、总数或统计范围不符")
		}
	}
	all := download(admin)
	if !strings.Contains(all, "事件修订 2") || !strings.Contains(all, "alerts.total") || !strings.Contains(all, "已核实影响</td><td>1</td>") || !strings.Contains(all, "仅有关联告警</td><td>1</td>") {
		t.Fatal("管理员缺少整案回执或报告正文")
	}
	body := download(auditor)
	if strings.Contains(body, "待处理事件风险评分") || strings.Contains(body, "资产影响快照") || strings.Contains(body, "（asset_group_b）") || strings.Contains(body, "case_cross") || !strings.Contains(body, "统计来源") {
		t.Fatal("只有报告授权的读者未获取原报告正文")
	}
	role, err := f.Runtime.SaveGovernanceRole(ctx, owner, governance.RoleChange{ID: "role_observe_reports", Name: "观察与报告",
		Enabled: true, AccessProfile: model.AccessProfile{Permissions: []string{model.ObserveAccess, model.ReportReadAccess}}})
	require(t, err)
	investigator, observer := download(loginRole(governance.Operator)), download(loginRole(role.ID))
	if !strings.Contains(investigator, "事件修订 2") || !strings.Contains(observer, "待处理事件风险评分") || strings.Contains(observer, "事件修订 2") {
		t.Fatal("全租户调查者与观测者没有按调查权限选择冻结回执")
	}
	var detail assistant.Job
	readers[0].request("GET", path, "", nil, &detail, 200)
	if len(detail.Evidence.Segments) != 0 || detail.Evidence.SHA256 != "" || detail.Answer != nil {
		t.Fatal("组内报告详情返回了租户级统计或总结")
	}
	return func() {
		changed := download(readers[0])
		if strings.Contains(changed, receiptA) || strings.Contains(changed, "（asset_group_a）") || !strings.Contains(changed, "没有适用于当前授权范围的资产影响快照") || !strings.Contains(changed, "没有适用于当前授权范围的冻结评分回执") || download(readers[1]) != b {
			t.Fatal("权限变化后的下载没有按当前授权使用冻结范围")
		}
		// 只有评分的旧报告继续展示其评分，对当时未保存的资产影响明确提示缺测。
		_, err := f.Owner.Pool.Exec(ctx, `UPDATE report_risk_snapshots SET summary=summary-'asset_impact'-'asset_impact_receipts'
		 WHERE tenant_id=$1 AND report_id=$2`, owner.TenantID, job.ID)
		require(t, err)
		oldRisk := download(admin)
		if !strings.Contains(oldRisk, "事件修订 2") || !strings.Contains(oldRisk, "没有适用于当前授权范围的资产影响快照") || strings.Contains(oldRisk, "已核实影响</td>") {
			t.Fatal("未保存资产快照的旧报告被重新计算或失去评分")
		}
		// 升级前的报告没有评分记录。仍须能下载原正文，不能用当前事件回填旧报告。
		_, err = f.Owner.Pool.Exec(ctx, `DELETE FROM report_risk_snapshots WHERE tenant_id=$1 AND report_id=$2`, owner.TenantID, job.ID)
		require(t, err)
		legacy := download(admin)
		if !strings.Contains(legacy, "统计来源") || !strings.Contains(legacy, "没有适用于当前授权范围的冻结评分回执") || strings.Contains(legacy, "case_cross") {
			t.Fatal("没有冻结记录的历史报告不能按原统计正文下载")
		}
	}
}
