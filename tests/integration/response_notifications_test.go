//go:build integration

package integration

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/qualityevent"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/migrations"
	"github.com/pressly/goose/v3"
)

func TestResponseSubscriptionMigrationKeepsEncryptedRevisionAndPendingDelivery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f, actor, _, _ := accountFixture(t, ctx)
	owner, err := sql.Open("pgx", f.OwnerDSN)
	require(t, err)
	provider, err := goose.NewProvider(goose.DialectPostgres, owner, migrations.FS)
	require(t, err)
	defer provider.Close()
	_, err = provider.DownTo(ctx, 66)
	require(t, err)

	vault, err := secrets.New(store.Token())
	require(t, err)
	// 直接写入第 66 版的历史行，新版渠道保存接口依赖后续迁移的列。
	require(t, f.Owner.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		for _, stream := range []string{"alerts", "quality"} {
			id := "legacy_" + stream
			config := notify.Config{Kind: "webhook", Name: "历史订阅", Enabled: true, Streams: []string{stream},
				Severities: []string{"high"}, Endpoint: "https://notify.example.invalid/owned"}
			raw, err := notify.Encode(config)
			if err != nil {
				return err
			}
			sealed, err := vault.Seal(actor.TenantID, "notification", id, 1, raw)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO notification_channels(tenant_id,id,revision,name,kind,enabled,severities,target,streams)
				VALUES($1,$2,1,$3,$4,true,'["high"]',$5,jsonb_build_array($6::text))`,
				actor.TenantID, id, config.Name, config.Kind, config.Public().Target, stream); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO notification_channel_versions(tenant_id,channel_id,revision,ciphertext)
				VALUES($1,$2,1,$3)`, actor.TenantID, id, sealed); err != nil {
				return err
			}
		}
		return nil
	}))
	ciphertext := func() string {
		t.Helper()
		var value string
		require(t, f.Owner.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT ciphertext FROM notification_channel_versions
				WHERE tenant_id=$1 AND channel_id='legacy_quality' AND revision=1`, actor.TenantID).Scan(&value)
		}))
		return value
	}
	before := ciphertext()
	now := time.Now().UTC()
	old := notify.Message{TenantID: actor.TenantID, BatchID: "legacy_plan", CreatedAt: now, Alerts: []notify.Summary{},
		DecisionTimeout: &notify.DecisionTimeout{PlanID: "legacy_plan", ExpiredAt: now}}
	raw, err := json.Marshal(old)
	require(t, err)
	require(t, f.Owner.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO notification_batches(tenant_id,id,upstream_batch_id,channel_id,channel_revision,message)
			VALUES($1,'legacy_notice','decision-timeout:legacy_plan','legacy_quality',1,$2)`, actor.TenantID, raw); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO notification_deliveries(tenant_id,id,batch_id,recipient,state)
			VALUES($1,'legacy_delivery','legacy_notice','','queued')`, actor.TenantID)
		return err
	}))

	_, err = provider.UpTo(ctx, 67)
	require(t, err)
	_, err = provider.UpTo(ctx, 67)
	require(t, err)
	var migratedStreams []string
	require(t, f.Owner.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT streams FROM notification_channels WHERE tenant_id=$1 AND id='legacy_quality'`,
			actor.TenantID).Scan(&migratedStreams)
	}))
	if !slices.Equal(migratedStreams, []string{"quality", notify.ResponseStream}) {
		t.Fatal("第 67 版未保留质量订阅并补齐处置订阅", migratedStreams)
	}
	_, err = provider.Up(ctx)
	require(t, err)
	channels, err := f.Runtime.NotificationChannels(ctx, actor.TenantID)
	require(t, err)
	if len(channels) != 2 || channels[0].ID != "legacy_alerts" || !slices.Equal(channels[0].Streams, []string{"alerts"}) ||
		channels[1].ID != "legacy_quality" || channels[1].Revision != 1 ||
		!slices.Equal(channels[1].Streams, migratedStreams) ||
		channels[0].EscalationSeconds != 0 || channels[0].NotifyRecurrence || ciphertext() != before {
		t.Fatal("迁移未保留旧订阅、配置修订或连接密文", channels)
	}
	lease, err := f.Runtime.LeaseNotification(ctx, actor.TenantID, vault)
	require(t, err)
	if lease.ID != "legacy_delivery" || lease.Message.DecisionTimeout == nil || lease.Message.DecisionTimeout.PlanID != old.BatchID ||
		!lease.Config.Accepts(notify.ResponseStream) || lease.Config.Endpoint != "https://notify.example.invalid/owned" {
		t.Fatal("迁移后已有投递未保留处置订阅或原连接配置", lease.ID, lease.Message)
	}
	items, _, err := f.Runtime.NotificationDeliveries(ctx, actor.TenantID, "", "", 10)
	require(t, err)
	if len(items) != 1 || items[0].Stream != notify.ResponseStream || items[0].RecordCount != 1 {
		t.Fatal("历史处置投递分类或记录数不符", items)
	}
}

func TestResponseDeviceAndEmergencyNotificationsDoNotReachQualityOnlyChannels(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f, actor, signer, command, _ := responseTaskFixture(t, ctx)
	id := transport.SensorIdentity{TenantID: actor.TenantID, SensorID: "sensor_response", RegistrationID: "registration_response"}
	received := make(chan notify.Message, 8)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 32768))
		var m notify.Message
		if err != nil || json.Unmarshal(body, &m) != nil || strings.Contains(string(body), "device_private_marker") ||
			strings.Contains(string(body), "target_ip") || strings.Contains(string(body), "config_sha256") {
			t.Error("投递材料未保持脱敏边界")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.Path != "/"+notify.ResponseStream && r.URL.Path != "/quality" ||
			(r.URL.Path == "/"+notify.ResponseStream) != m.HasResponse() {
			t.Error("处置与检测质量订阅串流", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- m
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(receiver.Close)
	networks, err := outbound.ParseNetworks("127.0.0.0/8")
	require(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(receiver.Certificate())
	policy := outbound.Policy{PrivateNetworks: networks, Roots: roots}
	vault, err := secrets.New(store.Token())
	require(t, err)
	on := true
	for _, stream := range []string{notify.ResponseStream, "quality", "alerts"} {
		_, err := f.Runtime.SaveNotificationChannel(ctx, actor, store.ChannelChange{ID: "notify_" + stream,
			Kind: "webhook", Name: "验收订阅", Enabled: &on, Streams: []string{stream}, Severities: []string{"critical"},
			Connection: &notify.Config{Endpoint: receiver.URL + "/" + stream}},
			vault, policy, "owned_response_notice")
		require(t, err)
	}
	expected := map[string]string{}
	for _, entry := range []struct{ state, kind string }{{"failed", notify.ResponseDeviceFailed}, {"unknown", notify.ResponseDeviceUnknown}} {
		task, err := f.Runtime.CreateResponseTask(ctx, actor, id.SensorID, "response_notice_"+entry.state, command, signer)
		require(t, err)
		delivery, err := f.Runtime.NextTask(ctx, id)
		require(t, err)
		if delivery == nil || delivery.ID != task {
			t.Fatal("设备处置未走原签名任务")
		}
		now := time.Now().UTC()
		receipt := control.Receipt{CommandID: task, CommandSHA256: control.Digest(delivery.Command), State: entry.state,
			Code: "device_private_marker", StartedAt: now, FinishedAt: &now, Result: json.RawMessage(`{"private":"device_private_marker"}`)}
		failure, tracer := disconnectedStore(t, ctx, f.RuntimeDSN, "INSERT INTO response_notification_outbox")
		err = failure.SaveReceipt(ctx, id, receipt)
		failure.Close()
		if err == nil || !tracer.fired.Load() {
			t.Fatal("通知登记故障未回滚设备回执", err)
		}
		current, err := f.Runtime.Task(ctx, actor.TenantID, task)
		require(t, err)
		if current.State != "delivered" {
			t.Fatal("回执与通知登记发生部分提交", current.State)
		}
		require(t, f.Runtime.SaveReceipt(ctx, id, receipt))
		require(t, f.Runtime.SaveReceipt(ctx, id, receipt))
		expected[entry.kind] = task
	}
	run, err := f.Runtime.StopDeviceActions(ctx, actor, "emergency_response_notice", false)
	require(t, err)
	retried, err := f.Runtime.StopDeviceActions(ctx, actor, "emergency_response_notice", false)
	require(t, err)
	if retried.ID != run.ID {
		t.Fatal("重试启动了另一轮急停")
	}
	for range 2 {
		_, err := f.Runtime.ResumeDeviceActions(ctx, actor, run.ID)
		require(t, err)
	}
	expected[notify.ResponseEmergencyStarted], expected[notify.ResponseEmergencyResumed] = run.ID, run.ID

	for _, prefix := range []string{"SELECT kind,object_id,step", "INSERT INTO notification_batches", "UPDATE response_notification_outbox SET processed=true"} {
		failure, tracer := disconnectedStore(t, ctx, f.RuntimeDSN, prefix)
		err := failure.EnqueueResponseNotices(ctx, actor.TenantID, vault)
		failure.Close()
		if err == nil || !tracer.fired.Load() {
			t.Fatal("处置投递故障未触发事务回滚", prefix, err)
		}
		partial, _, err := f.Runtime.NotificationDeliveries(ctx, actor.TenantID, "", "", 10)
		require(t, err)
		if len(partial) != 0 {
			t.Fatal("处置投递留下了部分提交", prefix, len(partial))
		}
	}
	for range 2 {
		require(t, f.Runtime.EnqueueResponseNotices(ctx, actor.TenantID, vault))
	}
	quality := notify.QualitySummary{ID: strings.Repeat("a", 64), SensorID: id.SensorID, Timestamp: time.Now().UTC(),
		Kind: "limitation", Title: qualityevent.Title("limitation")}
	require(t, f.Runtime.EnqueueQualityNotifications(ctx, actor.TenantID, "quality_"+strings.Repeat("a", 56), []notify.QualitySummary{quality}, vault))

	for range len(expected) + 1 {
		var lease store.NotificationLease
		eventually(t, ctx, "处置和检测质量投递可独立租赁", func() bool {
			var err error
			lease, err = f.Runtime.LeaseNotification(ctx, actor.TenantID, vault)
			if errors.Is(err, pgx.ErrNoRows) {
				return false
			}
			require(t, err)
			return true
		})
		result := (notify.Sender{Policy: policy}).Send(ctx, lease.Config, lease.Message)
		if result.State != "accepted" {
			t.Fatal("受控 HTTPS 夹具未受理", result)
		}
		require(t, f.Runtime.FinishNotification(ctx, lease, result))
	}
	for range len(expected) + 1 {
		m := <-received
		if m.Response == nil {
			if len(m.Quality) != 1 || m.Quality[0].ID != quality.ID {
				t.Fatal("检测质量通知引用错误", m)
			}
			continue
		}
		if expected[m.Response.Kind] != m.Response.ObjectID {
			t.Fatal("处置通知重复或引用其他动作", m.Response)
		}
		delete(expected, m.Response.Kind)
	}
	items, _, err := f.Runtime.NotificationDeliveries(ctx, actor.TenantID, "", "", 10)
	require(t, err)
	if len(expected) != 0 || len(items) != 5 {
		t.Fatal("遗漏或重复投递", expected, items)
	}
	for _, item := range items {
		if item.ChannelID != "notify_"+item.Stream || item.RecordCount != 1 || item.State != "accepted" {
			t.Fatal("投递记录分类或回执不符", item)
		}
	}
}
