//go:build integration

package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/decision"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/triage"
)

// 样本沿用已有研判的来源字段，只改变分数、人工结论和结论时间。
func insertCalibrationSamples(t *testing.T, ctx context.Context, f *isolatedDatabase, u model.Principal, source, prefix string, count, correct int, age time.Duration) {
	t.Helper()
	require(t, f.Owner.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		for _, sql := range []string{
			`INSERT INTO alert_triage_jobs(tenant_id,id,created_by,event_id,raw_sha256,provider_id,provider_revision,request,request_hash,idempotency_key_hash,template,evidence,prompt,prompt_hash,answer,state,result,deadline,created_at)
			 SELECT tenant_id,$3||n,created_by,'event_'||$3||n,raw_sha256,provider_id,provider_revision,request,request_hash,encode(sha256(convert_to($3||n,'UTF8')),'hex'),template,evidence,prompt,prompt_hash,jsonb_set(answer,'{confidence}','0.9'),state,result,deadline,now()-$6::interval
			 FROM alert_triage_jobs,generate_series(1,$4::int) n WHERE tenant_id=$1 AND id=$2 AND $5::int>=0`,
			`INSERT INTO alert_assessments(tenant_id,event_id,raw_sha256,revision,record,expires_at)
			 SELECT tenant_id,'event_'||$3||n,raw_sha256,1,jsonb_build_object('spec',jsonb_build_object('verdict',CASE WHEN n<=$5::int THEN 'confirmed' ELSE 'false_positive' END)),now()+interval '1 day'
			 FROM alert_triage_jobs,generate_series(1,$4::int) n WHERE tenant_id=$1 AND id=$2 AND $6::interval IS NOT NULL`,
			`INSERT INTO alert_assessment_changes(tenant_id,event_id,revision,created_by,idempotency_key_hash,input_hash,record,created_at,expires_at)
			 SELECT tenant_id,'event_'||$3||n,1,created_by,$3||n,$3||n,'{}',now()-$6::interval+n*interval '1 millisecond',now()+interval '1 day'
			 FROM alert_triage_jobs,generate_series(1,$4::int) n WHERE tenant_id=$1 AND id=$2 AND $5::int>=0`,
		} {
			if _, err := tx.Exec(ctx, sql, u.TenantID, source, prefix, count, correct, fmt.Sprintf("%d seconds", int(age.Seconds()))); err != nil {
				return err
			}
		}
		return nil
	}))
}

func TestTriageCalibrationConvertsScoresAndSuspendsAutomaticResponse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	f, c, signer, job, password := continuousAutomationFixtureWithLimit(t, ctx, "automatic", "", decision.Full, 10)
	u := c.Principal
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, u.Username, password)
	type directory struct {
		Items    []store.ModelCalibration `json:"items"`
		Required int                      `json:"required_samples"`
	}
	list := func() store.ModelCalibration {
		t.Helper()
		var out directory
		client.request("GET", "/decision-calibrations", "", nil, &out, 200)
		if len(out.Items) != 1 || out.Required != triage.CalibrationSamples || out.Items[0].ProviderID != job.Request.ProviderID {
			t.Fatal("模型准确率目录不符", out)
		}
		return out.Items[0]
	}
	resume := fmt.Sprintf("/decision-calibrations/%s/%d/resume", job.Request.ProviderID, job.Request.ProviderRevision)

	insertCalibrationSamples(t, ctx, f, u, job.ID, "calibration_a_", 40, 38, 72*time.Hour)
	require(t, f.Runtime.RefreshTriageCalibrations(ctx, u.TenantID))
	if item := list(); item.Report.Qualified || item.Report.Samples != 40 || item.SuspendedAt != nil || !item.Current {
		t.Fatal("样本不足时仍给出换算关系", item)
	}
	insertCalibrationSamples(t, ctx, f, u, job.ID, "calibration_b_", 40, 38, 48*time.Hour)
	require(t, f.Runtime.RefreshTriageCalibrations(ctx, u.TenantID))
	if item := list(); !item.Report.Qualified || item.Report.Samples != 80 || item.Report.Correct != 76 || item.SuspendedAt != nil {
		t.Fatal("达到样本数后没有换算关系", item)
	}
	_, run := completeContinuous(t, ctx, f, c, job, signer)
	if run.State != "queued" {
		t.Fatal("准确率正常时没有自动执行", run)
	}

	// 最近 30 条里只有 12 条判断正确，远低于此前表现。
	insertCalibrationSamples(t, ctx, f, u, job.ID, "calibration_c_", 30, 12, time.Hour)
	require(t, f.Runtime.RefreshTriageCalibrations(ctx, u.TenantID))
	require(t, f.Runtime.RefreshTriageCalibrations(ctx, u.TenantID))
	if item := list(); item.SuspendedAt == nil || !item.Report.Degraded {
		t.Fatal("准确率下降后没有停用自动处置", item)
	}
	count := func(sql string) (n int) {
		t.Helper()
		require(t, f.Owner.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, u.TenantID).Scan(&n) }))
		return n
	}
	if n := count(`SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action='decision.calibration.suspend'`); n != 1 {
		t.Fatal("停用审计缺失或重复", n)
	}
	degraded := insertContinuousTriage(t, ctx, f, u, job, "triage_calibration_degraded", "event_calibration_degraded", "192.0.2.21")
	_, run = completeContinuous(t, ctx, f, c, degraded, signer)
	if run.State != "awaiting_confirmation" || run.TaskID != "" {
		t.Fatal("准确率下降后仍自动执行", run)
	}

	client.request("POST", resume, "", nil, nil, 200)
	client.request("POST", resume, "", nil, nil, 409)
	client.request("POST", "/decision-calibrations/"+job.Request.ProviderID+"/0/resume", "", nil, nil, 400)
	client.request("GET", "/decision-calibrations?limit=1", "", nil, nil, 400)
	require(t, f.Runtime.RefreshTriageCalibrations(ctx, u.TenantID))
	if item := list(); item.SuspendedAt != nil || item.ResumedAt == nil {
		t.Fatal("管理员恢复后没有新结论又被停用", item)
	}
	require(t, f.Owner.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE sensor_tasks SET state='succeeded' WHERE tenant_id=$1`, u.TenantID)
		return err
	}))
	resumed := insertContinuousTriage(t, ctx, f, u, job, "triage_calibration_resumed", "event_calibration_resumed", "192.0.2.22")
	if _, run = completeContinuous(t, ctx, f, c, resumed, signer); run.State != "queued" {
		t.Fatal("恢复后没有继续自动执行", run)
	}
	// 组织隔离：其他组织看不到、也不能恢复本组织的记录。
	require(t, f.Runtime.TenantTx(ctx, "tenant_foreign", func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM triage_calibrations`).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Fatal("其他组织可以读取准确率", n)
		}
		return nil
	}))
	require(t, f.Owner.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE alert_triage_jobs SET created_at=now()-interval '181 days' WHERE tenant_id=$1`, u.TenantID)
		return err
	}))
	require(t, f.Runtime.RefreshTriageCalibrations(ctx, u.TenantID))
	if item := list(); item.Report.Samples != 0 || item.Report.Qualified {
		t.Fatal("样本到期后仍沿用旧换算关系", item)
	}
}

func TestAutomaticResponseWaitsForCalibrationUnlessPolicyAllowsReportedScore(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f, c, signer, job, _ := continuousFixture(t, ctx, "automatic")
	edit := decisionPolicyEdit(c.Policy)
	automatic := *edit.Definition.Continuous.Automatic
	automatic.AcceptUncalibratedScore = false
	edit.Definition.Continuous = &decision.ContinuousConfig{ProviderID: job.Request.ProviderID, ProviderRevision: 1, Automatic: &automatic}
	p, err := f.Runtime.SaveDecisionPolicy(ctx, c.Principal, "calibration_policy", edit)
	require(t, err)
	c.Policy = p
	waiting := insertContinuousTriage(t, ctx, f, c.Principal, job, "triage_uncalibrated", "event_uncalibrated", "192.0.2.31")
	if _, run := completeContinuous(t, ctx, f, c, waiting, signer); run.State != "awaiting_confirmation" || run.TaskID != "" {
		t.Fatal("样本不足时按自报分数自动执行", run)
	}
}
