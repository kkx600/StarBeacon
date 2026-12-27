//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
)

// 告警密集时同一渠道排队的告警合并发送，高危优先，每条投递仍各自保留回执。
func TestQueuedAlertsMergeIntoOneDeliveryWithHighSeverityFirst(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	const tenant = "notice_merge"
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "合并推送验收", "notice_admin", store.Token(), "admin"))
	var user string
	require(t, f.Owner.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id FROM users WHERE tenant_id=$1`, tenant).Scan(&user)
	}))
	actor := model.Principal{ID: user, TenantID: tenant, Username: "notice_admin", Role: "admin"}
	vault, err := secrets.New(store.Token())
	require(t, err)
	networks, err := outbound.ParseNetworks("127.0.0.0/8")
	require(t, err)
	on := true
	_, err = f.Runtime.SaveNotificationChannel(ctx, actor, store.ChannelChange{ID: "channel_merge", Kind: "webhook", Name: "合并推送", Enabled: &on,
		Streams: []string{"alerts"}, Severities: []string{"high", "low"}, Connection: &notify.Config{Endpoint: "https://127.0.0.1:9443/owned"}},
		vault, outbound.Policy{PrivateNetworks: networks}, "owned_merge")
	require(t, err)
	enqueue := func(batch, severity string, count int) {
		alerts := make([]notify.Summary, count)
		for i := range alerts {
			alerts[i] = notify.Summary{ID: fmt.Sprintf("%s_%d", batch, i), SensorID: "sensor_owned", Severity: severity, Timestamp: time.Now().UTC(), RuleID: "100001", RuleName: severity + " 规则"}
		}
		require(t, f.Runtime.EnqueueNotifications(ctx, tenant, batch, alerts, vault, ""))
	}
	lease := func() store.NotificationLease {
		t.Helper()
		require(t, f.Owner.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE notification_channels SET next_delivery_at=now()-interval '1 second' WHERE tenant_id=$1`, tenant)
			return err
		}))
		v, err := f.Runtime.LeaseNotification(ctx, tenant, vault)
		require(t, err)
		return v
	}
	for i := range 20 {
		enqueue(fmt.Sprintf("low_%d", i), "low", 3)
	}
	enqueue("high_0", "high", 1)
	// 测试消息单独发送，不与告警合并，也不排在低危之后。
	require(t, f.Runtime.EnqueueNotifications(ctx, tenant, "test_message", nil, vault, "channel_merge"))
	first, test := lease(), lease()
	if first.Message.Test {
		first, test = test, first
	}
	if !test.Message.Test || len(test.Merged) != 0 {
		t.Fatal("测试消息被合并，或排在低危告警之后", test.Message)
	}
	require(t, f.Runtime.FinishNotification(ctx, test, notify.Outcome{State: "accepted"}))
	if first.Message.Alerts[0].Severity != "high" || len(first.Message.Alerts) != 61 || len(first.Merged) != 20 {
		t.Fatal("排队告警没有合并，或高危未优先", len(first.Message.Alerts), len(first.Merged), first.Message.Alerts[0])
	}
	if text := first.Message.Text(); !strings.Contains(text, "共 61 条告警") || !strings.Contains(text, "高危 · high 规则 · 1 条\n低危 · low 规则 · 60 条") {
		t.Fatal("合并正文没有按规则汇总", text)
	}
	wrong := first
	wrong.Token = store.Token()
	if err := f.Runtime.FinishNotification(ctx, wrong, notify.Outcome{State: "accepted"}); !errors.Is(err, store.ErrConflict) {
		t.Fatal("错误租约可写入合并回执", err)
	}
	require(t, f.Runtime.FinishNotification(ctx, first, notify.Outcome{State: "accepted"}))
	accepted, _, err := f.Runtime.NotificationDeliveries(ctx, tenant, "", "accepted", 50)
	require(t, err)
	merged := 0
	for _, item := range accepted {
		if item.AlertCount > 0 {
			merged++
			if item.Attempts != 1 || item.Subject == "" {
				t.Fatal("合并后的投递记录不完整", item)
			}
		}
	}
	if merged != 21 {
		t.Fatal("合并的投递没有各自保留回执", merged)
	}
	// 单次发送有条数和大小上限，超出的留到下一次。
	for i := range 4 {
		enqueue(fmt.Sprintf("bulk_%d", i), "low", 100)
	}
	next := lease()
	body, err := json.Marshal(next.Message)
	require(t, err)
	if len(next.Message.Alerts) != 300 || len(body) > notify.MaxMergedBytes || len(next.Merged) != 2 {
		t.Fatal("合并大小没有上限", len(next.Message.Alerts), len(next.Merged), len(body))
	}
	require(t, f.Runtime.FinishNotification(ctx, next, notify.Outcome{State: "retry", Code: "connection_failed"}))
	remaining := lease()
	if len(remaining.Message.Alerts) != 100 || len(remaining.Merged) != 0 {
		t.Fatal("退避中的投递被提前合并", len(remaining.Message.Alerts), len(remaining.Merged))
	}
	require(t, f.Runtime.FinishNotification(ctx, remaining, notify.Outcome{State: "accepted"}))
}
