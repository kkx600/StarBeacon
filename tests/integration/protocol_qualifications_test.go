//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/protocolcap"
	sampledata "github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

func TestProtocolQualificationsBindSignedReplayAndConfigRevision(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	db := newIsolatedDatabase(t, ctx)
	tenant, foreign := store.RandomID("it_qual_"), store.RandomID("it_qual_")
	password := store.Token()
	for _, id := range []string{tenant, foreign} {
		require(t, admin.Bootstrap(ctx, db.Owner, id, "重放资格夹具", id, password, "admin"))
	}
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "重放资格夹具", tenant+"_viewer", password, "viewer"))
	_, signer, err := ed25519.GenerateKey(nil)
	require(t, err)
	api := func(username string) *liveHTTP {
		return authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime, Signer: signer}, username, password)
	}
	owner, other, viewer := api(tenant), api(foreign), api(tenant+"_viewer")
	probe := transport.SensorIdentity{TenantID: tenant, SensorID: "qualified_probe", RegistrationID: "qualified_registration"}
	revision := protocolcap.Revision{EngineSHA256: store.Hash("engine"), ConfigSHA256: store.Hash("config"), ProfileSHA256: store.Hash("profile")}
	report := &protocolcap.Report{State: "observed", EngineSHA256: revision.EngineSHA256, ConfigSHA256: revision.ConfigSHA256}
	health, err := json.Marshal(model.HostHealth{ProtocolCapabilities: report})
	require(t, err)
	var author string
	require(t, db.Owner.Pool.QueryRow(ctx, `SELECT id FROM users WHERE tenant_id=$1 AND role='admin'`, tenant).Scan(&author))
	_, err = db.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,health,last_seen)
	 VALUES($1,$2,'资格探针',$3,$4,now())`, tenant, probe.SensorID, probe.RegistrationID, health)
	require(t, err)

	now := time.Now().UTC().Truncate(time.Second)
	replay := control.Replay{SampleID: "sample_fixture", SampleSHA256: store.Hash("pcap"), SampleSize: 144, RuleMode: "registered"}
	subject := model.Principal{ID: author, TenantID: tenant, Role: "admin"}
	require(t, db.Runtime.ReserveSample(ctx, subject, sampledata.Sample{ID: replay.SampleID, Name: "资格验证样本", Size: replay.SampleSize}, 1024))
	require(t, db.Runtime.CompleteSample(ctx, subject, replay.SampleID, replay.SampleSHA256, "pcap", "fixture"))
	payload, err := json.Marshal(replay)
	require(t, err)
	command := control.Command{ID: "task_replay_fixture", TenantID: tenant, SensorID: probe.SensorID, RegistrationID: probe.RegistrationID,
		Kind: "rules.replay", IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), Payload: payload}
	raw, sig, err := control.Encode(command, signer)
	require(t, err)
	_, err = db.Owner.Pool.Exec(ctx, `INSERT INTO sensor_tasks(tenant_id,id,sensor_id,registration_id,kind,state,idempotency_key,
	 request_sha256,command,signature,command_sha256,created_by,expires_at,retain_until,delivery_count,replay_sample_id)
	 VALUES($1,$2,$3,$4,'rules.replay','delivered','protocol-fixture',$5,$6,$7,$5,$8,$9,now()+interval '1 day',1,$10)`,
		tenant, command.ID, probe.SensorID, probe.RegistrationID, control.Digest(raw), raw, sig, author, command.ExpiresAt, replay.SampleID)
	require(t, err)
	result, err := json.Marshal(map[string]any{"replay": "completed", "engine_version": "8.0.7", "engine_sha256": revision.EngineSHA256,
		"config_sha256": revision.ConfigSHA256, "profile_sha256": revision.ProfileSHA256, "sample_id": replay.SampleID,
		"sample_sha256": replay.SampleSHA256, "sample_bytes": replay.SampleSize, "rule_mode": replay.RuleMode, "rules_sha256": store.Hash("rules"),
		"packets_processed":     "12",
		"protocol_observations": protocolcap.ReplayObservations{"http": {Transactions: 1, ServerPorts: []uint16{18088}}}})
	require(t, err)
	done := now.Add(time.Second)
	require(t, db.Runtime.SaveReceipt(ctx, probe, control.Receipt{CommandID: command.ID, CommandSHA256: control.Digest(raw),
		State: "succeeded", Result: result, StartedAt: now, FinishedAt: &done}))
	check := protocolcap.Check{TaskID: command.ID, Protocol: "http", Scenario: "nonstandard_port", ExpectedPort: 18088}
	path := "/sensors/" + probe.SensorID + "/protocol-qualifications"
	viewer.request("POST", path, "", check, nil, 403)
	other.request("POST", path, "", check, nil, 404)
	other.request("GET", path, "", nil, nil, 404)
	var first, second protocolcap.Qualification
	owner.request("POST", path, "", check, &first, 200)
	owner.request("POST", path, "", check, &second, 200)
	if first.State != "observed" || first.SampleSHA256 != replay.SampleSHA256 || first.ReceiptSHA256 == "" || !first.RecordedAt.Equal(second.RecordedAt) {
		t.Fatalf("回执身份或冻结去重不正确：%+v / %+v", first, second)
	}
	check.ExpectedPort++
	owner.request("POST", path, "", check, nil, 409)
	var page store.ProtocolQualificationPage
	viewer.request("GET", path, "", nil, &page, 200)
	if len(page.Items) != 1 || !page.CurrentConfig || page.Items[0].Check.ExpectedPort != 18088 {
		t.Fatalf("当前配置没有读到该回执：%+v", page)
	}
	negative := protocolcap.Check{TaskID: command.ID, Protocol: "tls", Scenario: "encrypted", Expectation: "not_observed"}
	owner.request("POST", path, "", negative, &second, 200)
	if second.State != "not_observed" || second.Expectation != "not_observed" || second.ReceiptSHA256 != first.ReceiptSHA256 {
		t.Fatal("未观察到的反样本没有保留预期和同一真实重放回执", second)
	}
	negative.Expectation = "observed"
	owner.request("POST", path, "", negative, nil, 409)
	report.ConfigSHA256 = store.Hash("updated config")
	health, err = json.Marshal(model.HostHealth{ProtocolCapabilities: report})
	require(t, err)
	_, err = db.Owner.Pool.Exec(ctx, `UPDATE sensors SET health=$3 WHERE tenant_id=$1 AND id=$2`, tenant, probe.SensorID, health)
	require(t, err)
	owner.request("GET", path, "", nil, &page, 200)
	if len(page.Items) != 0 || page.CurrentConfig || len(page.Revisions) != 1 {
		t.Fatalf("新配置沿用了旧配置的资格：%+v", page)
	}
	history := path + "?config_sha256=" + revision.ConfigSHA256 + "&engine_sha256=" + revision.EngineSHA256 + "&profile_sha256=" + revision.ProfileSHA256
	owner.request("GET", history, "", nil, &page, 200)
	if page.CurrentConfig || len(page.Items) != 2 {
		t.Fatalf("不能查看冻结的旧剖面：%+v", page)
	}
}
