//go:build integration

package integration

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestOperationalHealthAndTraceShareCurrentTenantRecords(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	f, actor, other, password := accountFixture(t, ctx)
	const ref = "req_business_trace"
	const task = "task_business_trace"
	const probe = "probe_business_trace"
	require(t, f.Owner.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,last_seen,health)
		 VALUES($1,$2,'链路夹具','reg_business_trace',now(),jsonb_build_object('response_connectors',jsonb_build_array(
		 jsonb_build_object('status','ready','observed_at',now()),jsonb_build_object('status','unverified'))))`, actor.TenantID, probe)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO operation_audits(tenant_id,user_id,action,object_id,request_id) VALUES($1,$2,'sensor.task.diagnostics',$3,$4)`, actor.TenantID, actor.ID, task, ref); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO sensor_tasks(tenant_id,id,sensor_id,registration_id,kind,idempotency_key,request_sha256,command,signature,command_sha256,created_by,expires_at)
		 VALUES($1,$2,$3,'reg_business_trace','diagnostics',$4,'',decode('','hex'),decode('','hex'),'',$5,now()+interval '30 minutes')`, actor.TenantID, task, probe, ref, actor.ID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO model_providers(tenant_id,id,revision,public) VALUES($1,'model_business_trace',1,'{"enabled":true}')`, actor.TenantID)
		return err
	}))
	a := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, actor.Username, password)
	b := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, other.Username, password)
	var health store.BusinessHealth
	a.request("GET", "/platform/business-health", "", nil, &health, 200)
	if health.EnabledModels != 1 || health.ConnectorReady != 1 || health.ConnectorIssue != 1 || health.ObservedAt.Sub(health.WindowStart) != 24*time.Hour {
		t.Fatalf("业务回执未按本租户汇总：%+v", health)
	}
	b.request("GET", "/platform/business-health", "", nil, &health, 200)
	if health.EnabledModels != 0 || health.ConnectorReady != 0 || health.ConnectorIssue != 0 {
		t.Fatal("业务数据跨租户可见")
	}
	var trace store.OperationalTrace
	a.request("GET", "/platform/traces/"+ref, "", nil, &trace, 200)
	if len(trace.Steps) != 2 || trace.Steps[0].Reference != task || trace.Steps[1].Reference != task || trace.Steps[0].Kind == trace.Steps[1].Kind {
		t.Fatalf("追踪未串联请求与探针作业：%+v", trace)
	}
	b.request("GET", "/platform/traces/"+ref, "", nil, &trace, 200)
	if len(trace.Steps) != 0 {
		t.Fatal("追踪泄露其他租户的请求")
	}
}

func TestNotificationEscalationAcknowledgementAndRecurrence(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 60*time.Second)
	defer stop()
	f, actor, _, _ := accountFixture(t, ctx)
	vault, err := secrets.New(store.Token())
	require(t, err)
	enabled, recurrence, timeout := true, true, 60
	change := store.ChannelChange{ID: "channel_lifecycle_fixture", Name: "生命周期夹具", Kind: "webhook", Enabled: &enabled,
		Severities: []string{"medium", "high"}, Streams: []string{"alerts"}, EscalationSeconds: &timeout, NotifyRecurrence: &recurrence,
		Connection: &notify.Config{Endpoint: "https://example.invalid/webhook"}}
	_, err = f.Runtime.SaveNotificationChannel(ctx, actor, change, vault, outbound.Policy{}, "req_notice_lifecycle")
	require(t, err)
	now := time.Now().UTC().Add(-time.Minute)
	a := notify.Summary{ID: "alert_waiting_fixture", SensorID: "probe_fixture", Timestamp: now, Severity: "medium", RuleID: "1000001", RuleName: "受控告警", Correlation: strings.Repeat("a", 64)}
	b := a
	b.ID, b.Correlation = "alert_ack_fixture", strings.Repeat("b", 64)
	queue := func(batch string, items ...notify.Summary) {
		require(t, f.Runtime.EnqueueNotifications(ctx, actor.TenantID, batch, items, vault, ""))
	}
	queue("initial_episode_fixture", a, b)
	closed, err := f.Runtime.SaveAlertAssessment(ctx, actor, b.ID, store.Hash(b.ID), "close_alert_fixture", assessment.Change{
		Spec: assessment.Spec{Status: "closed", Verdict: "false_positive", Outcome: "unknown", Note: "已处理原告警", Evidence: []string{}},
	}, "req_alert_resolved")
	require(t, err)
	require(t, f.Owner.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE notification_alert_episodes SET due_at=now()-interval '1 second' WHERE tenant_id=$1`, actor.TenantID)
		return err
	}))
	require(t, f.Runtime.EnqueueAlertEscalations(ctx, actor.TenantID, vault))
	require(t, f.Runtime.EnqueueAlertEscalations(ctx, actor.TenantID, vault))
	a.ID, a.Timestamp, a.Severity = "alert_rising_fixture", now.Add(time.Second), "high"
	queue("risk_escalation_fixture", a)
	b.ID, b.Timestamp = "alert_recurrence_fixture", closed.UpdatedAt.Add(time.Second)
	queue("recurrence_fixture", b)
	queue("recurrence_fixture", b)
	deliveries, _, err := f.Runtime.NotificationDeliveries(ctx, actor.TenantID, "", "", 20)
	require(t, err)
	phases := map[string]int{}
	for _, delivery := range deliveries {
		phases[delivery.AlertPhase]++
	}
	if len(deliveries) != 4 || phases["escalation_timeout"] != 1 || phases["escalation_severity"] != 1 || phases["recurrence"] != 1 {
		t.Fatalf("已处置告警的升级、风险上升或复发去重错误：%v", phases)
	}
}

// 一个渠道限速时会积压大量投递，不能拖慢其他渠道，也不能改变优先级顺序。
func TestNotificationLeaseIgnoresThrottledBacklog(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 60*time.Second)
	defer stop()
	f, actor, _, _ := accountFixture(t, ctx)
	vault, err := secrets.New(store.Token())
	require(t, err)
	enabled := true
	for _, channel := range []string{"channel_busy", "channel_idle"} {
		_, err = f.Runtime.SaveNotificationChannel(ctx, actor, store.ChannelChange{ID: channel, Name: channel, Kind: "webhook", Enabled: &enabled, Severities: []string{"medium", "high"},
			Streams: []string{"alerts"}, Connection: &notify.Config{Endpoint: "https://example.invalid/webhook"}}, vault, outbound.Policy{}, "req_"+channel)
		require(t, err)
	}
	queue := func(batch, severity string) {
		require(t, f.Runtime.EnqueueNotifications(ctx, actor.TenantID, batch, []notify.Summary{{ID: "alert_" + batch, SensorID: "probe_fixture", Timestamp: time.Now().UTC(), Severity: severity,
			RuleID: "1000001", RuleName: "受控告警", Correlation: store.Hash(batch)}}, vault, ""))
	}
	queue("first_fixture", "medium")
	execute := func(sql string) {
		require(t, f.Owner.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, actor.TenantID)
			return err
		}))
	}
	execute(`INSERT INTO notification_deliveries(tenant_id,id,batch_id,channel_id,recipient,state,urgent) SELECT tenant_id,'backlog_'||n,batch_id,channel_id,n::text,'queued',true
		FROM notification_deliveries,generate_series(1,20000) n WHERE tenant_id=$1 AND channel_id='channel_busy'`)
	execute(`UPDATE notification_channels SET next_delivery_at=now()+interval '1 hour' WHERE tenant_id=$1 AND id='channel_busy'`)
	channelOf := func(lease store.NotificationLease) (channel string) {
		require(t, f.Owner.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT channel_id FROM notification_deliveries WHERE tenant_id=$1 AND id=$2`, actor.TenantID, lease.ID).Scan(&channel)
		}))
		return channel
	}
	began := time.Now()
	lease, err := f.Runtime.LeaseNotification(ctx, actor.TenantID, vault)
	require(t, err)
	if channelOf(lease) != "channel_idle" {
		t.Fatal("限速渠道的积压挡住了其他渠道")
	}
	t.Logf("积压 2 万条时领取一次用时 %s", time.Since(began).Round(time.Microsecond))
	if lease, err = f.Runtime.LeaseNotification(ctx, actor.TenantID, vault); !errors.Is(err, pgx.ErrNoRows) || lease.ID != "" {
		t.Fatal("没有可以发送的投递时仍领取到内容", lease.ID, err)
	}
	// 两个渠道都可以发送时，先发高危告警。
	queue("urgent_fixture", "high")
	execute(`DELETE FROM notification_deliveries WHERE tenant_id=$1 AND id LIKE 'backlog_%'`)
	execute(`UPDATE notification_channels SET next_delivery_at=now()-interval '1 second' WHERE tenant_id=$1`)
	for range 2 {
		lease, err = f.Runtime.LeaseNotification(ctx, actor.TenantID, vault)
		require(t, err)
		if lease.Message.Alerts[0].Severity != "high" {
			t.Fatal("高危告警没有优先发送", lease.Message.Alerts)
		}
	}
}
