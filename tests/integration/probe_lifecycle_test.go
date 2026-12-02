//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/probepki"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

func TestProbeLifecycleKeepsOldEvidenceAndTransfersOnlyCaptureSettings(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f, u, other, password := accountFixture(t, ctx)
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	ca := newProbeTestAuthority(t)
	api := &platform.API{DB: f.Runtime, Signer: signer, Authority: ca}
	a := authenticatedFaultHTTP(t, ctx, f.Runtime, api, u.Username, password)
	b := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, Signer: signer, Authority: ca}, other.Username, password)
	old := transport.SensorIdentity{TenantID: u.TenantID, SensorID: "probe_lifecycle_old", RegistrationID: "reg_lifecycle_old"}
	oldToken, err := probepki.NewCredential(old, "enroll_lifecycle_old")
	require(t, err)
	a.request("POST", "/sensor-enrollments", "enroll_lifecycle_old", probepki.EnrollmentInput{Token: oldToken, Name: "原探针", TTLSeconds: 3600}, nil, 200)
	csr, _, err := probepki.NewCSR(old)
	require(t, err)
	job, sign, err := f.Runtime.BeginProbeEnrollment(ctx, probepki.Exchange{Token: oldToken, CSR: csr})
	require(t, err)
	if !sign {
		t.Fatal("预期签发测试证书")
	}
	issued, signErr := ca.Sign(ctx, job)
	cert, err := f.Runtime.FinishProbeCertificate(ctx, job, issued, signErr)
	require(t, err)
	var expected = true
	settings := control.CaptureSettings{Interfaces: []string{"mirror0"}, BPFFilter: "ip", Threads: 2, Promiscuous: &expected}
	capture, _ := json.Marshal(map[string]any{"managed": true, "status": "running", "revision": 7, "applied_revision": 7, "applied_settings": settings, "interfaces": settings.Interfaces})
	health := model.HostHealth{ObservedAt: time.Now().UTC(), Capture: capture, TaskCapabilities: []string{control.ProbeDrainKind}, CommandSignerSHA256: control.Digest(public)}
	require(t, f.Runtime.Heartbeat(ctx, old, health))
	path := "/sensors/" + old.SensorID + "/lifecycle"
	var op, duplicate store.ProbeLifecycle
	a.request("POST", path, "wrong_destination", store.ProbeLifecycleInput{Kind: "migrate", Target: "missing_fixture"}, nil, 409)
	b.request("GET", path, "", nil, nil, 404)
	input := store.ProbeLifecycleInput{Kind: "migrate", Target: other.TenantID}
	a.request("POST", path, "begin_transfer", input, &op, 202)
	a.request("POST", path, "retry_transfer", input, &duplicate, 202)
	if op.ID != duplicate.ID || op.TaskID != duplicate.TaskID || op.Grant != "" {
		t.Fatal("排空前签发了迁移凭据，或重试重复下发任务")
	}
	finishPath := path + "/" + op.ID + "/finish"
	a.request("POST", finishPath, "too_early", map[string]any{}, nil, 409)
	require(t, f.Runtime.SensorCertificateActive(ctx, old, cert.Fingerprint, cert.NotAfter))
	task, err := f.Runtime.NextTask(ctx, old)
	require(t, err)
	command, err := control.Decode(task.Command, task.Signature, public, old.TenantID, old.SensorID, old.RegistrationID, time.Now())
	require(t, err)
	if command.Kind != control.ProbeDrainKind {
		t.Fatal("没有签名排空任务")
	}
	now := time.Now().UTC()
	proof := control.ProbeDrainProof{OperationID: op.ID, Settings: settings}
	proof.Settings.Threads++
	incorrect, _ := json.Marshal(proof)
	receipt := control.Receipt{CommandID: task.ID, CommandSHA256: control.Digest(task.Command), State: "succeeded", Result: incorrect, StartedAt: now, FinishedAt: &now}
	if err := f.Runtime.SaveReceipt(ctx, old, receipt); !errors.Is(err, control.ErrProbeDrain) {
		t.Fatal("篡改迁移配置的回执应失败", err)
	}
	proof.Settings = settings
	receipt.Result, _ = json.Marshal(proof)
	require(t, f.Runtime.SaveReceipt(ctx, old, receipt))
	health.ProbeDrain = &control.ProbeDrainStatus{OperationID: op.ID, SettingsSHA: control.CaptureSettingsDigest(settings), ObservedAt: now, State: "pending_upload"}
	require(t, f.Runtime.Heartbeat(ctx, old, health))
	a.request("POST", finishPath, "still_uploading", map[string]any{}, nil, 409)
	health.ProbeDrain.State = "drained"
	require(t, f.Runtime.Heartbeat(ctx, old, health))
	a.request("POST", finishPath, "finish_transfer", map[string]any{}, &op, 200)
	if op.FinishedAt == nil || op.Grant == "" || op.CertsPending != 0 {
		t.Fatal("没有完成旧身份退役并生成迁移凭据")
	}
	if err := f.Runtime.SensorCertificateActive(ctx, old, cert.Fingerprint, cert.NotAfter); !errors.Is(err, store.ErrSensorInactive) {
		t.Fatal("旧证书仍可接入", err)
	}
	if err := f.Runtime.SetSensorActive(ctx, u, old.SensorID, true, "retired_probe"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("已退役探针可直接启用", err)
	}
	newID := transport.SensorIdentity{TenantID: other.TenantID, SensorID: "probe_lifecycle_new", RegistrationID: "reg_lifecycle_new"}
	newToken, err := probepki.NewCredential(newID, "enroll_lifecycle_new")
	require(t, err)
	register := probepki.EnrollmentInput{Token: newToken, Name: "新探针", TTLSeconds: 3600, MigrationGrant: op.Grant}
	a.request("POST", "/sensor-enrollments", "wrong_transfer", register, nil, 403)
	b.request("POST", "/sensor-enrollments", "accept_transfer", register, nil, 200)
	newCSR, _, err := probepki.NewCSR(newID)
	require(t, err)
	newJob, _, err := f.Runtime.BeginProbeEnrollment(ctx, probepki.Exchange{Token: newToken, CSR: newCSR})
	require(t, err)
	var transferred control.CaptureSettings
	require(t, json.Unmarshal(newJob.CaptureSettings, &transferred))
	if control.CaptureSettingsDigest(transferred) != control.CaptureSettingsDigest(settings) {
		t.Fatal("目标探针未收到确认的基础采集参数")
	}
	newID.SensorID, newID.RegistrationID = "probe_replay_grant", "reg_replay_grant"
	register.Token, err = probepki.NewCredential(newID, "enroll_replay_grant")
	require(t, err)
	b.request("POST", "/sensor-enrollments", "replay_transfer", register, nil, 409)
	if err := f.Runtime.SensorActive(ctx, newID); !errors.Is(err, store.ErrSensorInactive) {
		t.Fatal("重复迁移凭据意外创建探针")
	}
}
