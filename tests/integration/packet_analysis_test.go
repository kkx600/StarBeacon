//go:build integration

package integration

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/jackc/pgx/v5"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/jobs"
	"github.com/kkx600/StarBeacon/internal/mcpaccess"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/store"
)

type offlinePacketFixture struct {
	packet packetanalysis.Packet
}

func (f offlinePacketFixture) Parse(_ context.Context, _, filter string, emit func(packetanalysis.Packet) error) (int, error) {
	if err := emit(f.packet); err != nil {
		return 0, err
	}
	if filter == "limited" {
		return 1, packetanalysis.ErrTimeLimit
	}
	return 1, nil
}

func TestPacketAnalysisFrozenJobGrantAndTenantBoundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	db := newIsolatedDatabase(t, ctx)
	tenant, foreign := store.RandomID("it_packet_analysis_"), store.RandomID("it_packet_analysis_")
	password := store.Token()
	for _, id := range []string{tenant, foreign} {
		require(t, admin.Bootstrap(ctx, db.Owner, id, "离线取证夹具", id, password, "admin"))
	}
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "离线取证夹具", tenant+"_viewer", password, "viewer"))
	user, _, err := db.Runtime.Password(ctx, tenant)
	require(t, err)
	dir := t.TempDir()
	samples, err := replay.NewLocal(filepath.Join(dir, "samples"), replay.MaxSampleBytes)
	require(t, err)
	objects, err := packetarchive.NewLocalObjects(filepath.Join(dir, "objects"))
	require(t, err)
	timestamp := time.Unix(1796086500, 123456789).UTC()
	payload := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2}
	var sample bytes.Buffer
	capture := pcapgo.NewWriterNanos(&sample)
	require(t, capture.WriteFileHeader(65535, layers.LinkTypeRaw))
	require(t, capture.WritePacket(gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: len(payload), Length: len(payload)}, payload))
	source := replay.Sample{ID: "offline_sample", Name: "fixture.pcap", Size: int64(sample.Len())}
	require(t, db.Runtime.ReserveSample(ctx, user, source, 1<<20))
	digest, format, err := samples.Put(ctx, replay.Key(tenant, source.ID), &sample, source.Size)
	require(t, err)
	require(t, db.Runtime.CompleteSample(ctx, user, source.ID, digest, format, "sample_seed"))
	queue, err := jobs.NewAnalysisWithPackets(db.Runtime, nil, outbound.Policy{}, nil, &jobs.PacketAnalysisWorker{
		DB: db.Runtime, Objects: objects, Samples: samples, Staging: dir, Parser: offlinePacketFixture{packet: packetanalysis.Packet{
			Ordinal: 1, EngineCapturedAt: &timestamp, CapturedLength: uint32(len(payload)), OriginalLength: uint32(len(payload)),
		}},
	})
	require(t, err)
	newAPI := func() *platform.API {
		return &platform.API{DB: db.Runtime, Jobs: queue, JobsReady: func() bool { return true }, PacketAnalysisEnabled: true, Packets: objects, PacketStaging: dir, Samples: samples}
	}
	owner := authenticatedFaultHTTP(t, ctx, db.Runtime, newAPI(), tenant, password)
	other := authenticatedFaultHTTP(t, ctx, db.Runtime, newAPI(), foreign, password)
	viewer := authenticatedFaultHTTP(t, ctx, db.Runtime, newAPI(), tenant+"_viewer", password)
	const path = "/packet-analysis/jobs"
	input := packetanalysis.Input{SampleID: source.ID, Filter: "ip"}
	var created, duplicate, cancelled packetanalysis.Job
	owner.request("POST", path, "offline-1", input, &created, 202)
	owner.request("POST", path, "offline-1", input, &duplicate, 202)
	if duplicate.ID != created.ID || created.Profile != packetanalysis.Profile || created.Source.Version != digest {
		t.Fatalf("创建结果没有冻结证据或复用幂等结果：%+v/%+v", created, duplicate)
	}
	owner.request("POST", path, "offline-1", packetanalysis.Input{SampleID: source.ID, Filter: "udp"}, nil, 409)
	other.request("GET", path+"/"+created.ID, "", nil, nil, 404)
	viewer.request("GET", path, "", nil, nil, 403)
	owner.request("POST", path, "offline-cancel", input, &cancelled, 202)
	owner.request("POST", path+"/"+cancelled.ID+"/cancel", "", nil, &cancelled, 200)
	if cancelled.State != "cancelled" {
		t.Fatal("取消没有持久化", cancelled.State)
	}
	require(t, queue.Start(ctx))
	defer func() {
		stop, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		require(t, queue.StopAndCancel(stop))
	}()
	for {
		created, err = db.Runtime.PacketAnalysis(ctx, user, created.ID)
		require(t, err)
		if created.State == "completed" {
			break
		}
		if created.State == "failed" {
			t.Fatalf("取证失败：%s", created.Code)
		}
		select {
		case <-ctx.Done():
			t.Fatal("取证任务未在期限内完成")
		case <-time.After(30 * time.Millisecond):
		}
	}
	if created.Limit != nil {
		t.Fatal("完整结果被标为部分结果", created.Limit)
	}
	var limited packetanalysis.Job
	owner.request("POST", path, "offline-limited", packetanalysis.Input{SampleID: source.ID, Filter: "limited"}, &limited, 202)
	eventually(t, ctx, "达到时限的取证任务保留部分结果", func() bool {
		owner.request("GET", path+"/"+limited.ID, "", nil, &limited, 200)
		return limited.State == "completed"
	})
	if limited.Hits != 1 || limited.Limit == nil || *limited.Limit != (packetanalysis.Limit{Reason: "time", Through: 1}) {
		t.Fatal("部分结果没有保存停止原因和位置", limited.Hits, limited.Limit)
	}
	resultPath := path + "/" + created.ID
	var result packetanalysis.Page
	owner.request("GET", resultPath+"/packets", "", nil, &result, 200)
	if len(result.Items) != 1 || result.Items[0].DataOffset != "40" || result.Items[0].SHA256 != packetarchive.Digest(payload) {
		t.Fatalf("可见结果没有完整映射原帧：%+v", result)
	}
	var comparison packetanalysis.Comparison
	ref := store.PacketAnalysisObservation{JobID: created.ID, Ordinal: 1}
	owner.request("POST", "/packet-analysis/observations/compare", "", map[string]any{"observations": []store.PacketAnalysisObservation{ref, ref}}, &comparison, 200)
	if comparison.FrameIdentity != "same_captured_bytes" || comparison.TemporalOrder != "indeterminate" {
		t.Fatalf("相同捕获被推导出虚假先后关系：%+v", comparison)
	}
	transform, err := json.Marshal(packetanalysis.DerivationRequest{Input: packetanalysis.ByteRange{Offset: 0, Length: 4}, Kind: "redact", Masks: []packetanalysis.ByteRange{{Offset: 1, Length: 2}}})
	require(t, err)
	request, err := http.NewRequestWithContext(ctx, "POST", owner.origin+owner.prefix+resultPath+"/packets/1/derive", bytes.NewReader(transform))
	require(t, err)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", owner.origin)
	request.Header.Set("X-CSRF-Token", owner.csrf)
	response, err := owner.client.Do(request)
	require(t, err)
	derived, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	require(t, err)
	require(t, response.Body.Close())
	if response.StatusCode != 200 || !bytes.Equal(derived, []byte{0x45, '*', '*', 20}) ||
		response.Header.Get("X-Content-SHA256") != packetarchive.Digest(derived) || response.Header.Get("X-Packet-Derivation") == "" {
		t.Fatal("有界派生未同时返回内容、摘要与变换证据", response.StatusCode)
	}
	owner.request("POST", resultPath+"/hold", "", map[string]any{"days": 20, "reason": "归档复核夹具"}, &created, 200)
	if created.HoldUntil.IsZero() {
		t.Fatal("制品保全未持久化")
	}
	const issuer = "https://owned.example.org"
	delegation := mcpaccess.Change{ID: "evidence_fixture", Name: "取证夹具", Subject: "owned", OAuthClientID: "evidence_client",
		Scopes: []string{"evidence:read", "evidence:download"}, Enabled: true, ExpiresAt: time.Now().Add(time.Hour), RequestsPerMinute: 10}
	binding, err := db.Runtime.SaveMCPBinding(ctx, user, issuer, delegation, "mcp_evidence_fixture")
	require(t, err)
	identity, err := db.Runtime.MCPIdentity(ctx, issuer, delegation.Subject, delegation.OAuthClientID)
	require(t, err)
	identity.GrantedScopes = []string{"evidence:read"}
	service := newAPI()
	evidence, err := service.MCPEvidence(ctx, identity, "packet-analysis", created.ID)
	require(t, err)
	encoded, err := json.Marshal(evidence)
	require(t, err)
	if !bytes.Contains(encoded, []byte(created.Artifact.SHA256)) || !bytes.Contains(encoded, []byte("hold_until")) || bytes.Contains(encoded, []byte("artifact_version")) {
		t.Fatal("证据资源未返回保全信息或泄露存储版本", string(encoded))
	}
	if _, err := service.MCPAuthorizeEvidenceDownload(ctx, identity, created.ID); !errors.Is(err, mcpaccess.ErrDenied) {
		t.Fatal("只读证据范围可签发下载授权", err)
	}
	identity.GrantedScopes = append(identity.GrantedScopes, "evidence:download")
	issued, err := service.MCPAuthorizeEvidenceDownload(ctx, identity, created.ID)
	require(t, err)
	encoded, err = json.Marshal(issued)
	require(t, err)
	var delegated store.PacketAnalysisDownloadGrant
	require(t, json.Unmarshal(encoded, &delegated))
	if delegated.Token == "" || delegated.ExpiresAt.After(time.Now().Add(3*time.Minute)) {
		t.Fatal("服务身份下载授权未限定生效期限")
	}
	_, err = db.Runtime.ConsumePacketAnalysisDownload(ctx, user, created.ID, delegated.Token, "mcp_consume_fixture")
	require(t, err)
	delegation.Enabled, delegation.ExpectedRevision = false, binding.Revision
	_, err = db.Runtime.SaveMCPBinding(ctx, user, issuer, delegation, "mcp_revoke_fixture")
	require(t, err)
	if _, err := service.MCPEvidence(ctx, identity, "packet-analysis", created.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("服务身份撤回后的证据仍可访问", err)
	}
	var grant store.PacketAnalysisDownloadGrant
	owner.request("POST", resultPath+"/exports", "", nil, &grant, 201)
	artifact, err := db.Runtime.ConsumePacketAnalysisDownload(ctx, user, created.ID, grant.Token, "download_fixture")
	require(t, err)
	if _, err := db.Runtime.ConsumePacketAnalysisDownload(ctx, user, created.ID, grant.Token, "reused"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("一次性授权被重复消费：%v", err)
	}
	data, err := objects.Range(ctx, packetarchive.AnalysisObjectKey(tenant, created.ID, artifact.SHA256), artifact.Version, 0, artifact.Bytes)
	require(t, err)
	content, err := io.ReadAll(data)
	require(t, err)
	require(t, data.Close())
	archive, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	require(t, err)
	if len(archive.File) != 4 || packetarchive.Digest(content) != artifact.SHA256 {
		t.Fatal("制品与授权摘要不一致")
	}
	owner.request("POST", resultPath+"/exports", "", nil, &grant, 201)
	require(t, db.Owner.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE replay_samples SET sha256=$3 WHERE tenant_id=$1 AND id=$2`, tenant, source.ID, packetarchive.Digest([]byte("changed")))
		return err
	}))
	owner.request("GET", resultPath+"/packets", "", nil, nil, 404)
	if _, err := db.Runtime.ConsumePacketAnalysisDownload(ctx, user, created.ID, grant.Token, "changed"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("原包变化后授权仍可使用：%v", err)
	}
}
