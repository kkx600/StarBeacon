//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket/pcapgo"
	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/ingest"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/testpcap"
	"github.com/kkx600/StarBeacon/internal/traffic"
	"github.com/kkx600/StarBeacon/internal/transport"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type archiveRange struct{ offset, length int64 }

type segmentRangeLog struct {
	packetarchive.ObjectStorage
	mu     sync.Mutex
	ranges []archiveRange
}

func (s *segmentRangeLog) Range(ctx context.Context, key, version string, offset, length int64) (io.ReadCloser, error) {
	s.mu.Lock()
	s.ranges = append(s.ranges, archiveRange{offset, length})
	s.mu.Unlock()
	return s.ObjectStorage.Range(ctx, key, version, offset, length)
}

func (s *segmentRangeLog) take() []archiveRange {
	s.mu.Lock()
	defer s.mu.Unlock()
	ranges := s.ranges
	s.ranges = nil
	return ranges
}

func TestPackedPacketArchiveWarmHTTPRangeLatencyAndIndexRecovery(t *testing.T) {
	checkPackedPacketArchive(t, "filesystem", func(_ context.Context, dir, tier string) packetarchive.ObjectStorage {
		objects, err := packetarchive.NewLocalObjects(filepath.Join(dir, tier))
		require(t, err)
		return objects
	})
}

func checkPackedPacketArchive(t *testing.T, backend string, open func(context.Context, string, string) packetarchive.ObjectStorage) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	const tenant, other, username = "warm_test", "warm_other", "packet_admin"
	password := store.Token()
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "温层归档验收", username, password, "admin"))
	require(t, admin.Bootstrap(ctx, f.Owner, other, "跨租户验收", other, password, "admin"))
	root := t.TempDir()
	pki, sensor, staging := filepath.Join(root, "pki"), filepath.Join(root, "sensor"), filepath.Join(root, "staging")
	require(t, os.Mkdir(staging, 0700))
	require(t, admin.DevPKI(pki, nil))
	id, err := admin.Provision(ctx, f.Owner, tenant, "sensor_owned", "温层归档采集器", pki, sensor)
	require(t, err)
	objects := open(ctx, root, "warm")
	ranges := &segmentRangeLog{ObjectStorage: objects}
	coldObjects := open(ctx, root, "cold")
	coldRanges := &segmentRangeLog{ObjectStorage: coldObjects}
	tls, err := transport.TLS(filepath.Join(pki, "ca.crt"), filepath.Join(pki, "server.crt"), filepath.Join(pki, "server.key"), true)
	require(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(tls)))
	sensorv1.RegisterSensorServiceServer(server, &ingest.Server{DB: f.Runtime, ControlOnly: true, Packets: objects, ColdPackets: coldObjects, PacketStaging: staging})
	go server.Serve(listener)
	defer server.Stop()

	db, err := bolt.Open(filepath.Join(root, "queue.db"), 0600, nil)
	require(t, err)
	defer db.Close()
	spool, err := packetarchive.NewSpool(db, filepath.Join(root, "spool"), tenant, id.SensorID, id.RegistrationID, 64<<20, 8<<20)
	require(t, err)
	spool.RetentionFile = filepath.Join(root, "policy.json")
	require(t, os.WriteFile(spool.RetentionFile, []byte(`{"network_domain":"warm_test","revision":1,"mode":"full"}`), 0600))
	frames, selected, err := testpcap.IndexedSegment()
	require(t, err)
	begin := frames[0].Info.Timestamp.Add(-time.Second)
	capture := packetarchive.Capture{ID: "warm_indexed", TenantID: tenant, SensorID: id.SensorID, RegistrationID: id.RegistrationID,
		RunID: "run_owned", Interface: "eth0", InterfaceMAC: "02:00:00:00:00:01", SettingsSHA256: packetarchive.Digest([]byte("warm-settings")), StartedAt: begin}
	pending, err := spool.Begin(capture)
	require(t, err)
	for _, frame := range frames {
		require(t, pending.Recorder.Write(frame.Info, frame.Raw, nil))
	}
	drops := uint64(0)
	require(t, pending.Seal(frames[len(frames)-1].Info.Timestamp.Add(time.Second), "rotation", &drops))
	row, err := spool.Prepare(ctx, pending.ID, "zstd")
	require(t, err)
	if row.Manifest == nil || row.Manifest.Encoding.Schema != packetarchive.PackedSchema || len(row.Manifest.Encoding.Frames) < 5 {
		t.Fatal("采集器未生成分段归档")
	}
	file, _, err := spool.OpenStored(row.ID)
	require(t, err)
	stored, err := io.ReadAll(file)
	file.Close()
	require(t, err)
	manifest, manifestSHA, err := row.Manifest.JSON()
	require(t, err)
	client := packetClient(t, listener.Addr().String(), pki, sensor)
	ack, err := sendPacket(t, ctx, client, manifest, stored, 0)
	require(t, err)
	var key string
	require(t, f.Owner.Pool.QueryRow(ctx, "SELECT object_key FROM packet_archives WHERE tenant_id=$1 AND id=$2", tenant, row.ID).Scan(&key))
	warmVersion, exists, err := objects.Locate(ctx, key, row.Manifest.Encoding.StoredBytes, row.Manifest.Encoding.StoredSHA256)
	require(t, err)
	if ack.ManifestSha256 != manifestSHA || !exists || !packetarchive.ValidObjectVersion(warmVersion) ||
		ack.ObjectVersion != warmVersion || backend == "filesystem" && warmVersion != row.Manifest.Encoding.StoredSHA256 {
		t.Fatal("上传确认未绑定分段清单和对象版本")
	}
	loadIndex := func() packetarchive.IndexRecord {
		t.Helper()
		var record packetarchive.IndexRecord
		require(t, f.Owner.Pool.QueryRow(ctx, `SELECT data,index_sha256 FROM packet_archive_flow_indexes
			WHERE tenant_id=$1 AND archive_id=$2 AND object_version=$3 AND manifest_sha256=$4`,
			tenant, row.ID, ack.ObjectVersion, manifestSHA).Scan(&record.Data, &record.SHA256))
		return record
	}
	checkIndex := func() {
		t.Helper()
		record := loadIndex()
		if record.SHA256 != row.Index.SHA256 || !bytes.Equal(record.Data, row.Index.Data) {
			t.Fatal("平台索引与采集器的派生索引不一致")
		}
	}
	checkIndex()
	require(t, f.Runtime.TenantTx(ctx, other, func(tx pgx.Tx) error {
		var count int
		err := tx.QueryRow(ctx, "SELECT count(*) FROM packet_archive_flow_indexes WHERE archive_id=$1", row.ID).Scan(&count)
		if count != 0 {
			t.Fatal("跨租户查询读到了分段索引")
		}
		return err
	}))

	httpA := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, Packets: ranges, ColdPackets: coldRanges, PacketStaging: staging, PacketBackend: backend}, username, password)
	httpB := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, Packets: ranges, PacketStaging: staging}, other, password)
	query := packetarchive.SessionRequest{ArchiveIDs: []string{row.ID}, Mode: "full_session", ClientIP: "192.0.2.10", ClientPort: 40000, ServerIP: "198.51.100.20", ServerPort: 80, ClientMAC: "02:00:00:00:00:01", ServerMAC: "02:00:00:00:00:02", VLANs: []uint16{}}
	httpB.request("POST", "/packet-archives/session-export", "", query, nil, 404)
	if len(ranges.take()) != 0 {
		t.Fatal("跨租户请求触发了对象读取")
	}
	body, err := json.Marshal(query)
	require(t, err)
	expectedSourceVersion := ack.ObjectVersion
	download := func() time.Duration {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, httpA.origin+httpA.prefix+"/packet-archives/session-export", bytes.NewReader(body))
		require(t, err)
		request.Header.Set("Origin", httpA.origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", httpA.csrf)
		started := time.Now()
		response, err := httpA.client.Do(request)
		require(t, err)
		raw, err := io.ReadAll(io.LimitReader(response.Body, packetarchive.MaxSegmentBytes+1))
		response.Body.Close()
		elapsed := time.Since(started)
		require(t, err)
		if response.StatusCode != 200 || response.Header.Get("X-Content-SHA256") != packetarchive.Digest(raw) || response.Header.Get("X-Session-Completeness") != query.Mode {
			t.Fatalf("温层响应未通过核验：%d %s", response.StatusCode, raw)
		}
		reader, err := pcapgo.NewNgReader(bytes.NewReader(raw), pcapgo.DefaultNgReaderOptions)
		require(t, err)
		var report packetarchive.SessionReport
		require(t, json.Unmarshal([]byte(reader.SectionInfo().Comment), &report))
		if len(report.Sources) != 1 || report.Sources[0].ObjectVersion != expectedSourceVersion || report.Sources[0].ManifestSHA256 != manifestSHA {
			t.Fatal("会话未保留对象版本与归档清单证据")
		}
		for _, want := range selected {
			got, info, err := reader.ReadPacketData()
			require(t, err)
			if !bytes.Equal(got, want.Raw) || !info.Timestamp.Equal(want.Info.Timestamp) {
				t.Fatal("温层返回了不同的源帧或捕获时间")
			}
		}
		if _, _, err = reader.ReadPacketData(); err != io.EOF {
			t.Fatal("温层混入了其他报文")
		}
		return elapsed
	}
	encoding := row.Manifest.Encoding
	target := archiveRange{encoding.Frames[1].StoredOffset, encoding.Frames[1].StoredLength}
	samples := make([]time.Duration, 40)
	for i := range samples {
		samples[i] = download()
		if got := ranges.take(); !slices.Equal(got, []archiveRange{target}) {
			t.Fatalf("温层检索必须只读取一帧：%v", got)
		}
	}
	slices.Sort(samples)
	t.Logf("分段取回实测 温层 %d 次 HTTP 完整导出，P95 %s，索引 %d 字节／存储 %d 字节，原始 %d 字节，Range %d 字节（1／%d 帧）",
		len(samples), samples[37], len(row.Index.Data), encoding.StoredBytes, encoding.RawBytes, target.length, len(encoding.Frames))
	_, err = f.Owner.Pool.Exec(ctx, "UPDATE packet_archive_flow_indexes SET data=$1 WHERE tenant_id=$2 AND archive_id=$3", []byte("damaged"), tenant, row.ID)
	require(t, err)
	if bytes.Equal(loadIndex().Data, row.Index.Data) {
		t.Fatal("未构造出损坏索引")
	}
	download()
	all := make([]archiveRange, 0, len(encoding.Frames)+1)
	for _, frame := range encoding.Frames {
		all = append(all, archiveRange{frame.StoredOffset, frame.StoredLength})
	}
	all = append(all, target)
	if got := ranges.take(); !slices.Equal(got, all) {
		t.Fatalf("恢复索引未按冻结版本完整读取后再选帧：%v", got)
	}
	checkIndex()
	download()
	if got := ranges.take(); !slices.Equal(got, []archiveRange{target}) {
		t.Fatalf("恢复后的请求仍读取了无关帧：%v", got)
	}
	files, err := os.ReadDir(staging)
	require(t, err)
	if len(files) != 0 {
		t.Fatal("归档上传或索引恢复遗留暂存文件", files)
	}

	t.Run("定稿窗口会话追加与未知提交恢复", func(t *testing.T) {
		es, err := store.OpenES(os.Getenv("SB_ES_URL"), "")
		require(t, err)
		t.Cleanup(func() { deleteTenantEvents(t, es, tenant) })
		begin := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
		archiveIDs := []string{"warm_window_1", "warm_window_2"}
		expectedBytes := make([]uint64, len(archiveIDs))
		for at, part := range [][]testpcap.SegmentFrame{selected[:4], selected[4:]} {
			start := begin.Add(time.Duration(at) * 3 * time.Second)
			var raw, stored bytes.Buffer
			// 同一 TCP 样本的连续报文放在相邻采集窗口，使用常规旧版原包格式。
			header := packetarchive.Capture{ID: archiveIDs[at], TenantID: tenant, SensorID: id.SensorID,
				RegistrationID: id.RegistrationID, RunID: "run_adjacent", Interface: "eth0", InterfaceMAC: "02:00:00:00:00:01",
				SettingsSHA256: packetarchive.Digest([]byte("same-capture-settings")), StartedAt: start}
			recorder, err := packetarchive.NewRecorder(&raw, header, 1<<20)
			require(t, err)
			for packet, frame := range part {
				info := frame.Info
				info.Timestamp = start.Add(time.Duration(packet) * time.Millisecond)
				require(t, recorder.Write(info, frame.Raw, nil))
				expectedBytes[at] += uint64(len(frame.Raw))
			}
			drops := uint64(0)
			header, err = recorder.Seal(start.Add(3*time.Second), "rotation", &drops)
			require(t, err)
			encoding, err := packetarchive.EncodeFrames(ctx, &stored, bytes.NewReader(raw.Bytes()), "zstd", packetarchive.DefaultFrameBytes)
			require(t, err)
			m := packetarchive.Manifest{Capture: header, Encoding: encoding}
			message, sha, err := m.JSON()
			require(t, err)
			accepted, err := sendPacket(t, ctx, client, message, stored.Bytes(), 0)
			require(t, err)
			if accepted.ManifestSha256 != sha {
				t.Fatal("相邻窗口没有实际持久确认")
			}
		}
		pending := func() int {
			t.Helper()
			var n int
			require(t, f.Owner.Pool.QueryRow(ctx, "SELECT count(*) FROM packet_session_outbox WHERE tenant_id=$1", tenant).Scan(&n))
			return n
		}
		if pending() != 3 {
			t.Fatal("持久确认与三份分段待办未原子登记")
		}
		_, err = f.Runtime.ProjectPacketSessions(ctx, other, func(store.PacketSessionBatch) error {
			t.Fatal("其他租户领取了会话分段")
			return nil
		})
		require(t, err)
		var index string
		write := func(batch store.PacketSessionBatch) error {
			index = batch.Index
			if err := es.EnsureIndex(ctx, batch.Index, batch.Partition); err != nil {
				return err
			}
			return errors.Join(es.Bulk(ctx, batch.Index, batch.Documents)...)
		}
		lost := errors.New("写入已完成但调用端未收到结果")
		if _, err = f.Runtime.ProjectPacketSessions(ctx, tenant, func(batch store.PacketSessionBatch) error {
			if err := write(batch); err != nil {
				return err
			}
			return lost
		}); !errors.Is(err, lost) || pending() != 3 {
			t.Fatal("未知写入结果没有保留待办", err)
		}
		updated, err := f.Owner.Pool.Exec(ctx, "UPDATE packet_session_outbox SET next_at=now() WHERE tenant_id=$1 AND attempts=1", tenant)
		require(t, err)
		if updated.RowsAffected() != 1 {
			t.Fatal("未知结果没有登记重试")
		}
		for range 3 {
			_, err = f.Runtime.ProjectPacketSessions(ctx, tenant, write)
			require(t, err)
		}
		if pending() != 0 {
			t.Fatal("成功投影没有回收已处理待办")
		}
		logsDBRequest(t, ctx, os.Getenv("SB_ES_URL"), "POST", "/"+index+"/_refresh", nil, 200)
		h := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, username, password)
		hOther := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, other, password)
		const viewer = "warm_viewer"
		require(t, admin.Bootstrap(ctx, f.Owner, tenant, "分段只读验收", viewer, password, "viewer"))
		hViewer := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, viewer, password)
		request := model.TrafficSearchRequest{SearchRequest: model.SearchRequest{Start: begin.Add(-time.Second), End: begin.Add(8 * time.Second),
			SourceIP: "192.0.2.10"}, SensorID: id.SensorID, RegistrationID: id.RegistrationID, EventKind: traffic.PacketSessionKind}
		for _, httpClient := range []*liveHTTP{h, hViewer} {
			var list traffic.Result
			httpClient.request("POST", "/traffic/search", "", request, &list, 200)
			if list.Total != 2 || len(list.Items) != 2 || list.Items[0].EventID == list.Items[1].EventID {
				t.Fatalf("同一连接的两个窗口没有独立追加，搜索得到 %d 条", list.Total)
			}
			for at, item := range list.Items {
				want := 1 - at
				data := item.Details.Segment
				if data == nil || data.ArchiveID != archiveIDs[want] || data.RunID != "run_adjacent" || data.OriginalBytes != expectedBytes[want] ||
					data.RetainedBytes != expectedBytes[want] || !data.WindowStart.Equal(begin.Add(time.Duration(want)*3*time.Second)) ||
					(item.Event.Original == "") != (httpClient == hViewer) {
					t.Fatal("分段来源、实际计数、窗口或原文权限有误", want)
				}
			}
		}
		var empty traffic.Result
		hOther.request("POST", "/traffic/search", "", request, &empty, 200)
		if empty.Total != 0 {
			t.Fatal("跨租户检索返回了会话分段")
		}
		request.EventKind = ""
		h.request("POST", "/traffic/search", "", request, &empty, 200)
		if empty.Total != 0 {
			t.Fatal("旧协议查询混入派生会话分段")
		}
	})

	t.Run("冷层核验切换、失败重试及原证据读取", func(t *testing.T) {
		advanced, err := f.Runtime.MigratePacketArchive(ctx, objects, coldObjects, staging)
		require(t, err)
		if advanced {
			t.Fatal("未满三十天的对象提前转层")
		}
		_, err = f.Owner.Pool.Exec(ctx, "UPDATE packet_archives SET created_at=now()-interval '31 days' WHERE tenant_id=$1 AND id=$2", tenant, row.ID)
		require(t, err)
		caller := model.Principal{TenantID: tenant, Role: "admin"}
		require(t, f.Owner.Pool.QueryRow(ctx, "SELECT id FROM users WHERE tenant_id=$1 AND username=$2", tenant, username).Scan(&caller.ID))
		load := func() store.PacketArchive {
			t.Helper()
			item, err := f.Runtime.PacketArchive(ctx, caller, row.ID)
			require(t, err)
			return item
		}
		retryNow := func() {
			t.Helper()
			_, err := f.Owner.Pool.Exec(ctx, "UPDATE packet_archives SET lease_until=now() WHERE tenant_id=$1 AND id=$2", tenant, row.ID)
			require(t, err)
		}
		readErr := errors.New("受控冷对象回读失败")
		failRead := func() error { return readErr }
		fault := &inspectionObjectBoundary{ObjectStorage: coldObjects}
		fault.setHook(failRead)
		advanced, err = f.Runtime.MigratePacketArchive(ctx, objects, fault, staging)
		if !advanced || !errors.Is(err, readErr) {
			t.Fatal("冷制品没有实际核验或错误被吞没", err)
		}
		if item := load(); item.ColdEncoding == nil || item.ReadObject().Cold || item.WarmRemoved {
			t.Fatal("未核验的冷对象提前切换或温层被回收")
		}
		download()
		ranges.take()
		retryNow()

		reclaimErr := errors.New("受控温对象删除失败")
		advanced, err = f.Runtime.MigratePacketArchive(ctx, packetRemovalFailure{ObjectStorage: objects, err: reclaimErr}, coldObjects, staging)
		if !advanced || !errors.Is(err, reclaimErr) {
			t.Fatal("未知上传结果未复用冻结冷制品", err)
		}
		item := load()
		active := item.ReadObject()
		if !active.Cold || item.WarmRemoved || !item.Manifest.Encoding.ColdMatches(active.Encoding) ||
			item.ManifestSHA256 != manifestSHA || !item.ExpiresAt.Equal(ack.ExpiresAt.AsTime()) {
			t.Fatal("切换改变了上传凭证、保留期或逻辑帧目录")
		}
		retryNow()
		fault.setHook(failRead)
		advanced, err = f.Runtime.MigratePacketArchive(ctx, objects, fault, staging)
		if !advanced || !errors.Is(err, readErr) || load().WarmRemoved {
			t.Fatal("冷层暂时不可读时回收了剩余温层副本", err)
		}
		retryNow()
		advanced, err = f.Runtime.MigratePacketArchive(ctx, objects, coldObjects, staging)
		require(t, err)
		if !advanced || !load().WarmRemoved {
			t.Fatal("温层回收失败后没有恢复")
		}
		if _, exists, err := objects.Locate(ctx, item.ObjectKey, encoding.StoredBytes, encoding.StoredSHA256); err != nil || exists {
			t.Fatal("温层对象仍在", err)
		}
		coldVersion, exists, err := coldObjects.Locate(ctx, active.Key, active.Encoding.StoredBytes, active.Encoding.StoredSHA256)
		require(t, err)
		if !exists || !packetarchive.ValidObjectVersion(coldVersion) || coldVersion != active.Version {
			t.Fatal("冷层服务端回读版本与切换记录不一致")
		}
		expectedSourceVersion = active.Version
		coldRanges.take()
		download()
		coldFrame := active.Encoding.Frames[1]
		if got := coldRanges.take(); !slices.Equal(got, []archiveRange{{coldFrame.StoredOffset, coldFrame.StoredLength}}) ||
			len(ranges.take()) != 0 {
			t.Fatal("冷层导出未按所选帧读取或使用了温层", got)
		}
		checkIndex()
		confirmed, err := sendPacket(t, ctx, client, manifest, stored, 0)
		require(t, err)
		if confirmed.ObjectVersion != ack.ObjectVersion || confirmed.StoredSha256 != ack.StoredSha256 ||
			confirmed.ManifestSha256 != ack.ManifestSha256 || !confirmed.ExpiresAt.AsTime().Equal(ack.ExpiresAt.AsTime()) {
			t.Fatal("迁移后重投改变了原上传确认")
		}
		var inspection packetarchive.PacketInspection
		httpA.request("GET", "/packet-archives/"+row.ID+"/packets/1", "", nil, &inspection, 200)
		if inspection.ManifestSHA256 != manifestSHA || inspection.RawSHA256 != encoding.RawSHA256 ||
			inspection.PacketSHA256 != packetarchive.Digest(frames[0].Raw) {
			t.Fatal("冷对象查看丢失原始包或凭证", inspection.Number)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, httpA.origin+httpA.prefix+"/packet-archives/"+row.ID+"/download", nil)
		require(t, err)
		response, err := httpA.client.Do(request)
		require(t, err)
		raw, err := io.ReadAll(io.LimitReader(response.Body, encoding.RawBytes+1))
		response.Body.Close()
		require(t, err)
		if response.StatusCode != 200 || response.Header.Get("X-Content-SHA256") != encoding.RawSHA256 ||
			int64(len(raw)) != encoding.RawBytes || packetarchive.Digest(raw) != encoding.RawSHA256 {
			t.Fatal("冷层整段下载未返回原始证据", response.StatusCode)
		}
		t.Logf("原包独立回读 backend=%s warm_version=%s cold_version=%s manifest_sha256=%s raw_sha256=%s",
			backend, warmVersion, coldVersion, manifestSHA, packetarchive.Digest(raw))
		flowRequest := map[string]string{"endpoint_a": "192.0.2.10:40000", "endpoint_b": "198.51.100.20:80",
			"transport": "tcp", "vlan": "", "manifest_sha256": manifestSHA, "archive_raw_sha256": encoding.RawSHA256}
		var flowPacket packetarchive.SegmentFlowInspection
		httpA.request("POST", "/packet-archives/"+row.ID+"/flow-packets/1", "", flowRequest, &flowPacket, 200)
		if flowPacket.ManifestSHA256 != manifestSHA || flowPacket.PacketSHA256 != packetarchive.Digest(selected[0].Raw) {
			t.Fatal("冷层分段查看丢失原始包或凭证", flowPacket.Number)
		}
		var settings struct {
			ColdState string                    `json:"cold_state"`
			Cold      store.PacketColdUsage     `json:"cold"`
			Warm      store.PacketStorageStatus `json:"warm"`
		}
		httpA.request("GET", "/packet-storage", "", nil, &settings, 200)
		if settings.ColdState != "ready" || settings.Cold.Archives != "1" ||
			settings.Cold.StoredBytes != strconv.FormatInt(active.Encoding.StoredBytes, 10) || settings.Warm.Archives != "2" {
			t.Fatal("冷暖层使用量未隔离", settings)
		}
		allStorage, err := f.Runtime.PacketStorageStatus(ctx, caller, backend, objects, packetarchive.Pool{}, true)
		require(t, err)
		if allStorage.Archives != "3" || allStorage.Oldest == nil || !allStorage.Oldest.Equal(item.CreatedAt) {
			t.Fatal("运行状态回溯范围遗漏冷层归档", allStorage)
		}
		otherUsage, err := f.Runtime.PacketColdUsage(ctx, other)
		require(t, err)
		if otherUsage.Archives != "0" || otherUsage.StoredBytes != "0" {
			t.Fatal("冷层用量跨租户泄露", otherUsage)
		}
		var audits int
		require(t, f.Owner.Pool.QueryRow(ctx, "SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND object_id=$2 AND action IN ('pcap.cold.migrate','pcap.cold.warm_reclaimed')", tenant, row.ID).Scan(&audits))
		if audits != 2 {
			t.Fatal("冷层操作审计缺失或重试重复写入", audits)
		}
		_, err = f.Owner.Pool.Exec(ctx, "UPDATE packet_archives SET expires_at=now()-interval '1 second' WHERE tenant_id=$1 AND id=$2", tenant, row.ID)
		require(t, err)
		result, err := f.Runtime.SweepPacketArchives(ctx, objects, packetarchive.Pool{}, coldObjects)
		require(t, err)
		if result.Deleted != 1 {
			t.Fatal("到期冷对象未按原保留期回收", result)
		}
		if _, exists, err := coldObjects.Locate(ctx, active.Key, active.Encoding.StoredBytes, active.Encoding.StoredSHA256); err != nil || exists {
			t.Fatal("冷层指定版本仍在", err)
		}

		material, _, body := packetMaterial(t, id, "warm_pending_expiry")
		manifest, _, err := material.JSON()
		require(t, err)
		_, err = sendPacket(t, ctx, client, manifest, body, 0)
		require(t, err)
		_, err = f.Owner.Pool.Exec(ctx, "UPDATE packet_archives SET created_at=now()-interval '31 days' WHERE tenant_id=$1 AND id=$2", tenant, material.Capture.ID)
		require(t, err)
		fault.setHook(failRead)
		advanced, err = f.Runtime.MigratePacketArchive(ctx, objects, fault, staging)
		if !advanced || !errors.Is(err, readErr) {
			t.Fatal("受控冷对象未停留在待核验状态", err)
		}
		pending, err := f.Runtime.PacketArchive(ctx, caller, material.Capture.ID)
		require(t, err)
		if pending.ColdEncoding == nil || pending.ColdVersion != "" || pending.WarmRemoved {
			t.Fatal("待核验对象的原证据状态错误")
		}
		coldMaterial := material
		coldMaterial.Encoding = *pending.ColdEncoding
		coldKey := packetarchive.ObjectKey(coldMaterial)
		_, err = f.Owner.Pool.Exec(ctx, "UPDATE packet_archives SET expires_at=now()-interval '1 second',lease_until=now() WHERE tenant_id=$1 AND id=$2", tenant, pending.ID)
		require(t, err)
		if result, err = f.Runtime.SweepPacketArchives(ctx, objects, packetarchive.Pool{}); !errors.Is(err, packetarchive.ErrIntegrity) || result.Deleted != 0 {
			t.Fatal("无法清理冷对象时错误删除证据目录", err)
		}
		result, err = f.Runtime.SweepPacketArchives(ctx, objects, packetarchive.Pool{}, coldObjects)
		require(t, err)
		if result.Deleted != 1 {
			t.Fatal("未移除过期的待核验制品", result)
		}
		if _, exists, err := coldObjects.Locate(ctx, coldKey, coldMaterial.Encoding.StoredBytes, coldMaterial.Encoding.StoredSHA256); err != nil || exists {
			t.Fatal("待核验的冷对象仍在", err)
		}
	})
}
