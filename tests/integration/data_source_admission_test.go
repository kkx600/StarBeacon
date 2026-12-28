//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/datasource"
	"github.com/kkx600/StarBeacon/internal/enginehealth"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestDataSourceAdmissionReservesOnceAndRecordsOnlyDurableBatches(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
	defer cancel()
	db := newIsolatedDatabase(t, ctx)
	tenant := store.RandomID("data_source_test_")
	password := store.Token()
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "数据来源夹具", tenant, password, "admin"))
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "数据来源夹具", tenant+"_owner", password, "viewer"))
	u, _, err := db.Runtime.Password(ctx, tenant)
	require(t, err)
	owner, _, err := db.Runtime.Password(ctx, tenant+"_owner")
	require(t, err)
	a := authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime}, tenant, password)
	viewer := authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime}, owner.Username, password)
	viewer.request("GET", "/data-sources", "", nil, nil, 403)
	identity := transport.SensorIdentity{TenantID: tenant, SensorID: "fixture_probe", RegistrationID: store.RandomID("reg_")}
	proofTime := time.Now().UTC()
	health, err := json.Marshal(model.HostHealth{ObservedAt: proofTime, EngineHealth: &enginehealth.Report{
		SchemaVersion: enginehealth.Schema, State: "observed", Source: "registered_process", PID: 1,
		ConfigSHA256: fmt.Sprintf("%064x", 1), RulesSHA256: fmt.Sprintf("%064x", 2), ObservedAt: proofTime,
		StartedAt: proofTime.Add(-time.Minute), FileRuleCount: 1, RulesLoaded: 1}})
	require(t, err)
	require(t, db.Owner.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO sensors(tenant_id,id,registration_id,active,name,last_seen,health) VALUES($1,$2,$3,true,'来源验收探针',now(),$4)`,
			tenant, identity.SensorID, identity.RegistrationID, health)
		return err
	}))
	spec := datasource.Spec{Key: datasource.Key{Kind: datasource.EVE}, Name: "受控来源", NetworkDomain: "生产一区", OwnerID: u.ID,
		SensorID: identity.SensorID, RegistrationID: identity.RegistrationID, Quota: datasource.Quota{EventsPerSecond: 1, BytesPerSecond: 256}}
	var source datasource.Source
	a.request("POST", "/data-sources", "", spec, &source, 201)
	path := "/data-sources/" + source.ID + "/change"
	a.request("POST", path, "", datasource.Change{Action: "activate", ExpectedRevision: 1}, nil, 409)
	a.request("POST", path, "", datasource.Change{Action: "verify", ExpectedRevision: 1}, &source, 200)
	a.request("POST", path, "", datasource.Change{Action: "activate", ExpectedRevision: 2}, &source, 200)
	a.request("POST", path, "", datasource.Change{Action: "transfer", ExpectedRevision: 3, OwnerID: owner.ID}, &source, 200)
	if source.OwnerID != owner.ID || source.State != datasource.Active || source.VerifiedAt == nil {
		t.Fatal("激活与责任人移交的状态不一致", source)
	}
	nats, err := bus.OpenNamespace(ctx, os.Getenv("SB_NATS_URL"), store.RandomID("t52_source_"))
	require(t, err)
	require(t, nats.Ensure(ctx, 1, 16<<20))
	t.Cleanup(func() {
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		defer nats.Close()
		for _, stream := range bus.StreamNames() {
			require(t, nats.JS.DeleteStream(clean, nats.StreamName(stream)))
		}
	})
	batch := func(start uint64) *sensorv1.EventBatch {
		b := &sensorv1.EventBatch{SensorId: identity.SensorID, SensorRegistrationId: identity.RegistrationID, ProducerEpoch: "fixture_epoch", StreamId: "context", RouteToken: "fixture_route", SchemaVersion: "1.0"}
		observed := proofTime.Add(-time.Minute)
		raw := []byte(`{"event_type":"flow","src_ip":"192.0.2.5"}`)
		digest := sha256.Sum256(raw)
		for i := start; i < start+500; i++ {
			b.Records = append(b.Records, &sensorv1.EventRecord{EventId: contract.EventID(tenant, identity.RegistrationID, "fixture_epoch", i, 0), SourceGenerationId: "fixture_epoch",
				SourceOffset: i, Sequence: i, EventType: "flow", PayloadSchema: "suricata.eve.v1", ContentType: "application/json", Payload: raw,
				ObservedAt: timestamppb.New(observed), EventTime: timestamppb.New(observed), RawSha256: digest[:], PayloadSha256: digest[:]})
		}
		contract.Seal(b)
		require(t, contract.Validate(tenant, identity.SensorID, identity.RegistrationID, b))
		return b
	}
	first := batch(1)
	permit, err := db.Runtime.ReserveDataSources(ctx, identity, first)
	require(t, err)
	var page store.DataSourcePage
	a.request("GET", "/data-sources", "", nil, &page, 200)
	if len(page.Items) != 1 || page.Items[0].Quality != nil {
		t.Fatal("尚未收到持久确认的批次不应计入质量", page)
	}
	second := batch(501)
	_, err = db.Runtime.ReserveDataSources(ctx, identity, second)
	var delay *datasource.Delay
	if !errors.As(err, &delay) || delay.Reason != "quota" {
		t.Fatal("超过本来源配额的批次未被限流", err)
	}
	retry, err := db.Runtime.ReserveDataSources(ctx, identity, first)
	require(t, err)
	if retry.AlreadyDelivered {
		t.Fatal("配额保留不能伪造持久确认")
	}
	raw, err := proto.Marshal(first)
	require(t, err)
	received := time.Now().UTC()
	require(t, nats.Publish(ctx, "sb.events.context", first.BatchId, bus.Envelope{TenantID: tenant, ReceivedAt: received, Batch: raw}))
	require(t, db.Runtime.FinishDataSources(ctx, identity, first, permit, received))
	require(t, db.Runtime.FinishDataSources(ctx, identity, first, retry, received))
	a.request("GET", "/data-sources?day="+received.Format(time.DateOnly), "", nil, &page, 200)
	quality := page.Items[0].Quality
	if quality == nil || quality.Records != 500 || quality.Late != 500 || quality.MissingTime != 500 || quality.MissingSecondary != 500 || page.Items[0].Clock != "unknown" {
		t.Fatal("接收质量应仅计已持久确认、且计数不因重试翻倍", page)
	}
	a.request("POST", path, "", datasource.Change{Action: "pause", ExpectedRevision: 4}, &source, 200)
	retry, err = db.Runtime.ReserveDataSources(ctx, identity, first)
	require(t, err)
	if !retry.AlreadyDelivered {
		t.Fatal("停用前已接收的旧批次应保留原回执")
	}
	var receiptMinutes float64
	require(t, db.Owner.Pool.QueryRow(ctx, `SELECT extract(epoch FROM expires_at-now())/60 FROM ingest_source_receipts WHERE tenant_id=$1 AND batch_id=$2`, tenant, first.BatchId).Scan(&receiptMinutes))
	if receiptMinutes < 28 || receiptMinutes > 30 {
		t.Fatal("批次回执的有效期不符合预期", receiptMinutes)
	}
	_, err = db.Runtime.ReserveDataSources(ctx, identity, second)
	if !errors.As(err, &delay) || delay.Reason != "paused" {
		t.Fatal("停用未阻止新批次", err)
	}
	// 从追加的末端分类恢复清理，覆盖迁移后的高位续点及三类到期数据。
	require(t, db.Owner.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		for _, table := range []string{"ingest_source_receipts", "ingest_source_quality", "ingest_source_positions"} {
			if _, err := tx.Exec(ctx, "UPDATE "+table+" SET expires_at=now()-interval '1 minute' WHERE tenant_id=$1", tenant); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO retention_maintenance(tenant_id,next_category) VALUES($1,60)
			ON CONFLICT(tenant_id) DO UPDATE SET next_category=EXCLUDED.next_category`, tenant)
		return err
	}))
	report, err := db.Runtime.SweepHistory(ctx)
	require(t, err)
	if report.ByTable["ingest_source_receipts"] != 1 || report.ByTable["ingest_source_quality"] != 1 || report.ByTable["ingest_source_positions"] != 1 {
		t.Fatal("数据源清理遗漏到期记录", report)
	}
	var nextCategory int
	require(t, db.Owner.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT next_category FROM retention_maintenance WHERE tenant_id=$1", tenant).Scan(&nextCategory)
	}))
	if nextCategory != 60 {
		t.Fatal("数据源清理续点未与到期记录删除一并提交", nextCategory)
	}
}
