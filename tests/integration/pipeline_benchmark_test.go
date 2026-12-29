//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/agent"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/config"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/ingest"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/normalize"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/worker"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// pipelineBench 使用真实数据库、队列和索引测量单个环节的处理上限，不生成验收结论。
type pipelineBench struct {
	owner, db *store.Postgres
	queue     *bus.Bus
	es        *store.Elasticsearch
	tenant    string
	directory string
}

// benchSetting 从 SB_BENCH_* 读取并发参数，用于比较不同配置。
func benchSetting(name string, fallback int) int {
	if value, err := strconv.Atoi(os.Getenv("SB_BENCH_" + name)); err == nil && value > 0 {
		return value
	}
	return fallback
}

func newPipelineBench(b *testing.B) *pipelineBench {
	b.Helper()
	ctx := b.Context()
	database := newIsolatedDatabase(b, ctx)
	p := &pipelineBench{owner: database.Owner, tenant: store.RandomID("bench_"), directory: b.TempDir()}
	var err error
	p.db, err = store.OpenPool(ctx, database.RuntimeDSN, int32(benchSetting("CONNECTIONS", 16)))
	require(b, err)
	b.Cleanup(p.db.Close)
	p.queue, err = bus.OpenNamespace(ctx, os.Getenv("SB_NATS_URL"), store.RandomID("bench_"))
	require(b, err)
	b.Cleanup(p.queue.Close)
	b.Cleanup(func() {
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		for _, name := range bus.StreamNames() {
			_ = p.queue.JS.DeleteStream(clean, p.queue.StreamName(name))
		}
	})
	require(b, p.queue.Ensure(ctx, 1, 2<<30))
	p.es, err = store.OpenES(os.Getenv("SB_ES_URL"), "")
	require(b, err)
	p.es.Layout.Context.Shards = benchSetting("SHARDS", 1)
	require(b, p.es.EnsurePolicy(ctx))
	b.Cleanup(func() { deleteTenantEvents(b, p.es, p.tenant) })
	require(b, admin.DevPKI(filepath.Join(p.directory, "pki"), nil))
	require(b, admin.Bootstrap(ctx, p.owner, p.tenant, "吞吐测量", p.tenant, store.Token(), "admin"))
	return p
}

func (p *pipelineBench) serve(b *testing.B, service *ingest.Server) string {
	b.Helper()
	return serveIngest(b, filepath.Join(p.directory, "pki"), service)
}

func serveIngest(t testing.TB, pki string, service *ingest.Server) string {
	t.Helper()
	server, err := transport.TLS(filepath.Join(pki, "ca.crt"), filepath.Join(pki, "server.crt"), filepath.Join(pki, "server.key"), true)
	require(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(server)), grpc.MaxRecvMsgSize(4<<20))
	sensorv1.RegisterSensorServiceServer(grpcServer, service)
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(grpcServer.Stop)
	return listener.Addr().String()
}

func (p *pipelineBench) client(b *testing.B, address, name string) sensorv1.SensorServiceClient {
	b.Helper()
	directory := filepath.Join(p.directory, name)
	identity, err := transport.TLS(filepath.Join(p.directory, "pki/ca.crt"), filepath.Join(directory, "agent.crt"), filepath.Join(directory, "agent.key"), false)
	require(b, err)
	connection, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(identity)))
	require(b, err)
	b.Cleanup(func() { _ = connection.Close() })
	return sensorv1.NewSensorServiceClient(connection)
}

func (p *pipelineBench) sensor(b *testing.B, name string) transport.SensorIdentity {
	b.Helper()
	id, err := admin.Provision(b.Context(), p.owner, p.tenant, name, name, filepath.Join(p.directory, "pki"), filepath.Join(p.directory, name))
	require(b, err)
	return id
}

// eventBatch 生成内容各不相同的 EVE 事件，单条约 1.1 KB，与采集器实际上报的协议记录相当。
func eventBatch(id transport.SensorIdentity, stream, route string, first, records int) *sensorv1.EventBatch {
	now := time.Now().UTC()
	out := &sensorv1.EventBatch{SensorId: id.SensorID, SensorRegistrationId: id.RegistrationID, ProducerEpoch: "wal_bench", SchemaVersion: "1.0", StreamId: stream, RouteToken: route}
	for i := range records {
		n := first + i
		kind, detail := "http", ""
		if stream == "alerts" {
			kind, detail = "alert", fmt.Sprintf(`"alert":{"signature_id":%d,"gid":1,"rev":2,"severity":2,"signature":"吞吐测量样本 %d","category":"Misc activity"},`, 9100000+n%500, n%500)
		}
		payload := fmt.Appendf(nil, `{"timestamp":%q,"event_type":%q,"flow_id":%d,"src_ip":"10.%d.%d.%d","src_port":%d,"dest_ip":"198.51.100.%d","dest_port":80,"proto":"TCP","app_proto":"http",%s"http":{"hostname":"host-%d.example.test","url":"/api/v1/resource/%d?session=%x","http_user_agent":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0 Safari/537.36","http_content_type":"application/json","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":%d},"padding":%q}`,
			now.Format(time.RFC3339Nano), kind, uint64(n)+1<<40, n>>16&255, n>>8&255, n&255, 1024+n%60000, n%250, detail, n%1000, n, sha256.Sum256([]byte(fmt.Sprint(n))), n%4096, fmt.Sprintf("%0400d", n))
		digest := sha256.Sum256(payload)
		record := &sensorv1.EventRecord{Sequence: uint64(n) + 1, SourceGenerationId: "gen_bench", SourceOffset: uint64(n) * 2048, ContentType: "application/json", PayloadSchema: "suricata.eve.v1", EventType: kind, Payload: payload, PayloadSha256: digest[:], RawSha256: digest[:], EventTime: timestamppb.New(now), ObservedAt: timestamppb.New(now)}
		record.EventId = contract.EventID(id.TenantID, id.RegistrationID, record.SourceGenerationId, record.SourceOffset, record.RecordOrdinal)
		out.Records = append(out.Records, record)
	}
	contract.Seal(out)
	return out
}

func waitDrained(t testing.TB, queue *bus.Bus, name string) {
	t.Helper()
	stream, err := queue.JS.Stream(t.Context(), queue.StreamName(name))
	require(t, err)
	for {
		state, err := stream.Info(t.Context())
		require(t, err)
		if state.State.Msgs == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// BenchmarkIndexerThroughput 测量单个索引进程从队列到索引和数据库登记的处理速度。
func BenchmarkIndexerThroughput(b *testing.B) {
	for _, load := range []struct {
		stream  string
		records int
	}{{"context", 500}, {"context", 20}, {"context", 2}, {"alerts", 100}, {"alerts", 1}} {
		b.Run(fmt.Sprintf("%s-%d", load.stream, load.records), func(b *testing.B) {
			p := newPipelineBench(b)
			ctx := b.Context()
			id := p.sensor(b, "bench_sensor")
			route, err := p.db.Route(ctx, id, load.stream)
			require(b, err)
			publish, _ := errgroup.WithContext(ctx)
			publish.SetLimit(16)
			for i := range b.N {
				publish.Go(func() error {
					batch := eventBatch(id, load.stream, route.Token, i*load.records, load.records)
					raw, err := proto.Marshal(batch)
					if err != nil {
						return err
					}
					return p.queue.Publish(ctx, "sb.events."+load.stream, batch.BatchId, bus.Envelope{TenantID: id.TenantID, Partition: route.Partition, Index: route.Index, ReceivedAt: time.Now().UTC(), Batch: raw})
				})
			}
			require(b, publish.Wait())
			require(b, p.es.EnsureIndex(ctx, route.Index, route.Partition))
			run, stop := context.WithCancel(ctx)
			done := make(chan error, 1)
			b.ResetTimer()
			go func() {
				done <- (&worker.Indexer{Bus: p.queue, ES: p.es, DB: p.db, Concurrency: benchSetting("CONCURRENCY", worker.DefaultConcurrency)}).Run(run)
			}()
			waitDrained(b, p.queue, map[string]string{"alerts": bus.Alerts, "context": bus.Context}[load.stream])
			b.StopTimer()
			stop()
			require(b, <-done)
			b.ReportMetric(float64(b.N*load.records)/b.Elapsed().Seconds(), "events/s")
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "batches/s")
		})
	}
}

// BenchmarkIngestThroughput 测量单个接入进程在多探针同时上报时的持久确认速度。
func BenchmarkIngestThroughput(b *testing.B) {
	for _, load := range []struct{ sensors, records int }{{1, 500}, {16, 500}, {64, 20}, {256, 2}} {
		b.Run(fmt.Sprintf("sensors-%d-records-%d", load.sensors, load.records), func(b *testing.B) {
			p := newPipelineBench(b)
			address := p.serve(b, &ingest.Server{DB: p.db, Bus: p.queue})
			batches := make([][]*sensorv1.EventBatch, load.sensors)
			clients := make([]sensorv1.SensorServiceClient, load.sensors)
			for i := range load.sensors {
				name := fmt.Sprintf("bench_%d", i)
				id := p.sensor(b, name)
				clients[i] = p.client(b, address, name)
				route, err := clients[i].GetRoute(b.Context(), &sensorv1.RouteRequest{StreamId: "context"})
				require(b, err)
				for n := i; n < b.N; n += load.sensors {
					batches[i] = append(batches[i], eventBatch(id, "context", route.Token, n*load.records, load.records))
				}
			}
			var accepted atomic.Int64
			b.ResetTimer()
			upload, ctx := errgroup.WithContext(b.Context())
			for i, client := range clients {
				upload.Go(func() error {
					for _, batch := range batches[i] {
						stream, err := client.UploadEvents(ctx)
						if err != nil {
							return err
						}
						if err = stream.Send(batch); err != nil {
							return err
						}
						ack, err := stream.Recv()
						if err != nil {
							return err
						}
						if err = contract.ValidateAck(batch, ack); err != nil {
							return err
						}
						_ = stream.CloseSend()
						accepted.Add(int64(len(batch.Records)))
					}
					return nil
				})
			}
			require(b, upload.Wait())
			b.StopTimer()
			b.ReportMetric(float64(accepted.Load())/b.Elapsed().Seconds(), "events/s")
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "batches/s")
		})
	}
}

// BenchmarkPacketArchiveIngest 测量平台核验并保存原包分段的速度，按原始字节计。TMPDIR 应指向真实磁盘。
func BenchmarkPacketArchiveIngest(b *testing.B) {
	const packets, payload = 45_000, 1400
	for _, sensors := range []int{1, 4, 12} {
		b.Run(fmt.Sprintf("sensors-%d", sensors), func(b *testing.B) {
			p := newPipelineBench(b)
			objects, err := packetarchive.NewLocalObjects(filepath.Join(p.directory, "objects"))
			require(b, err)
			staging := filepath.Join(p.directory, "staging")
			require(b, os.Mkdir(staging, 0700))
			address := p.serve(b, &ingest.Server{DB: p.db, ControlOnly: true, Packets: objects, PacketStaging: staging})
			type segment struct{ manifest, stored []byte }
			segments := make([][]segment, sensors)
			clients := make([]sensorv1.SensorServiceClient, sensors)
			frames := benchFrames(payload)
			for n := range b.N {
				i := n % sensors
				name := fmt.Sprintf("bench_%d", i)
				if clients[i] == nil {
					p.sensor(b, name)
					clients[i] = p.client(b, address, name)
				}
				var registration string
				require(b, p.owner.TenantTx(b.Context(), p.tenant, func(tx pgx.Tx) error {
					return tx.QueryRow(b.Context(), "SELECT registration_id FROM sensors WHERE tenant_id=$1 AND id=$2", p.tenant, name).Scan(&registration)
				}))
				start := time.Now().UTC().Add(-time.Hour)
				capture := packetarchive.Capture{ID: store.RandomID("packet_"), TenantID: p.tenant, SensorID: name, RegistrationID: registration, RunID: "run_bench", Interface: "eth0", InterfaceMAC: "02:00:00:00:00:01", SettingsSHA256: packetarchive.Digest([]byte("bench")), StartedAt: start}
				var raw, stored bytes.Buffer
				recorder, err := packetarchive.NewRecorder(&raw, capture, 256<<20)
				require(b, err)
				for k := range packets {
					frame := frames[k%len(frames)]
					require(b, recorder.Write(gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(k) * 20 * time.Microsecond), CaptureLength: len(frame), Length: len(frame)}, frame, nil))
				}
				drops := uint64(0)
				capture, err = recorder.Seal(start.Add(time.Second), "rotation", &drops)
				require(b, err)
				encoding, err := packetarchive.EncodeFrames(b.Context(), &stored, bytes.NewReader(raw.Bytes()), "zstd", packetarchive.MaxFrameBytes)
				require(b, err)
				manifest, _, err := (packetarchive.Manifest{Capture: capture, Encoding: encoding}).JSON()
				require(b, err)
				segments[i] = append(segments[i], segment{manifest, stored.Bytes()})
				b.SetBytes(encoding.RawBytes)
			}
			b.ResetTimer()
			upload, ctx := errgroup.WithContext(b.Context())
			for i, client := range clients {
				upload.Go(func() error {
					for _, item := range segments[i] {
						stream, err := client.UploadPacketArchive(ctx)
						if err != nil {
							return err
						}
						if err = stream.Send(&sensorv1.PacketArchiveChunk{ManifestJson: item.manifest}); err != nil {
							return err
						}
						for offset := 0; offset < len(item.stored); offset += 128 << 10 {
							if err = stream.Send(&sensorv1.PacketArchiveChunk{Offset: uint64(offset), Data: item.stored[offset:min(offset+128<<10, len(item.stored))]}); err != nil {
								break
							}
						}
						if _, err = stream.CloseAndRecv(); err != nil {
							return err
						}
					}
					return nil
				})
			}
			require(b, upload.Wait())
		})
	}
}

// BenchmarkSearchLatency 测量 30 个并发用户查询最近 24 小时数据的响应时间。SB_BENCH_EVENTS 调整协议记录条数。
func BenchmarkSearchLatency(b *testing.B) {
	const users = 30
	p := newPipelineBench(b)
	ctx := b.Context()
	id := p.sensor(b, "bench_sensor")
	events := benchSetting("EVENTS", 200_000)
	now := time.Now().UTC()
	load, _ := errgroup.WithContext(ctx)
	load.SetLimit(32)
	for _, stream := range []struct {
		name  string
		count int
	}{{"alerts", events / 10}, {"context", events}} {
		route, err := p.db.Route(ctx, id, stream.name)
		require(b, err)
		require(b, p.es.EnsureIndex(ctx, route.Index, route.Partition))
		for first := 0; first < stream.count; first += contract.MaxBatchRecords {
			load.Go(func() error {
				batch := eventBatch(id, stream.name, route.Token, first, contract.MaxBatchRecords)
				docs := make([]model.Alert, 0, len(batch.Records))
				for _, record := range batch.Records {
					doc, err := normalize.Normalize(id.TenantID, id.SensorID, id.RegistrationID, record, now)
					if err != nil {
						return err
					}
					docs = append(docs, doc)
				}
				return errors.Join(p.es.Bulk(ctx, route.Index, docs)...)
			})
		}
	}
	require(b, load.Wait())
	response, err := p.es.API.Indices.Refresh(p.es.API.Indices.Refresh.WithIndex(contract.SharedIndexPrefix+"*"), p.es.API.Indices.Refresh.WithContext(ctx))
	require(b, err)
	response.Body.Close()
	query := func(n int) model.SearchRequest {
		q := model.SearchRequest{Start: now.Add(-24 * time.Hour), End: now.Add(time.Hour), Page: 1 + n%5, PageSize: 20}
		switch n % 4 {
		case 1:
			q.SourceIP = fmt.Sprintf("10.%d.%d.%d", n*500>>16&255, n*500>>8&255, n*500&255)
		case 2:
			q.Protocol = "tcp"
		case 3:
			q.DestinationIP = fmt.Sprintf("198.51.100.%d", n%250)
		}
		return q
	}
	for _, kind := range []string{"alerts", "traffic"} {
		b.Run(kind, func(b *testing.B) {
			latencies := make([]time.Duration, b.N)
			var next atomic.Int64
			group, ctx := errgroup.WithContext(b.Context())
			for range users {
				group.Go(func() error {
					for {
						n := int(next.Add(1)) - 1
						if n >= b.N {
							return nil
						}
						started := time.Now()
						var err error
						if kind == "alerts" {
							_, err = p.es.Search(ctx, id.TenantID, query(n))
						} else {
							_, err = p.es.SearchTraffic(ctx, id.TenantID, model.TrafficSearchRequest{SearchRequest: query(n)})
						}
						if err != nil {
							return err
						}
						latencies[n] = time.Since(started)
					}
				})
			}
			require(b, group.Wait())
			slices.Sort(latencies)
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "queries/s")
			for _, percent := range []int{50, 95, 99} {
				b.ReportMetric(float64(latencies[(len(latencies)-1)*percent/100].Milliseconds()), fmt.Sprintf("p%d-ms", percent))
			}
		})
	}
}

// benchFrames 生成 64 条 UDP 流的报文，正文一半随机、一半为零，压缩率与普通业务流量接近。
func benchFrames(payload int) [][]byte {
	frames := make([][]byte, 64)
	for i := range frames {
		frame := make([]byte, 42+payload)
		copy(frame, []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45, 0})
		binary.BigEndian.PutUint16(frame[16:], uint16(28+payload))
		frame[22], frame[23] = 64, 17
		copy(frame[26:], []byte{10, 0, 0, byte(i), 198, 51, 100, 7})
		binary.BigEndian.PutUint16(frame[34:], uint16(20000+i))
		binary.BigEndian.PutUint16(frame[36:], 9000)
		binary.BigEndian.PutUint16(frame[38:], uint16(8+payload))
		_, _ = rand.Read(frame[42 : 42+payload/2])
		frames[i] = frame
	}
	return frames
}

// BenchmarkPacketArchiveDelivery 测量单台采集器从已封存原包到平台确认的持续速度，按原始字节计。
func BenchmarkPacketArchiveDelivery(b *testing.B) {
	const segment, payload = 64 << 20, 1400
	for _, retention := range []string{"full", "smart"} {
		b.Run(retention, func(b *testing.B) {
			p := newPipelineBench(b)
			objects, err := packetarchive.NewLocalObjects(filepath.Join(p.directory, "objects"))
			require(b, err)
			staging := filepath.Join(p.directory, "staging")
			require(b, os.Mkdir(staging, 0700))
			address := p.serve(b, &ingest.Server{DB: p.db, ControlOnly: true, Packets: objects, PacketStaging: staging})
			id := p.sensor(b, "bench_probe")
			wal, err := agent.OpenWAL(filepath.Join(p.directory, "agent.db"), id.TenantID, id.SensorID, id.RegistrationID, 1<<30)
			require(b, err)
			b.Cleanup(func() { _ = wal.Close() })
			spool, err := packetarchive.NewSpool(wal.DB, filepath.Join(p.directory, "packets"), id.TenantID, id.SensorID, id.RegistrationID, 8<<30, segment)
			require(b, err)
			spool.RetentionFile = filepath.Join(p.directory, "retention.json")
			require(b, os.WriteFile(spool.RetentionFile, fmt.Appendf(nil, `{"network_domain":"bench","revision":1,"mode":%q}`, retention), 0600))
			frames := benchFrames(payload)
			const packets = (segment - 2<<20) / (payload + 100)
			for n := range b.N {
				start := time.Now().UTC().Add(-time.Hour)
				pending, err := spool.Begin(packetarchive.Capture{ID: fmt.Sprintf("packet_%06d", n), TenantID: id.TenantID, SensorID: id.SensorID, RegistrationID: id.RegistrationID, RunID: "run_bench", Interface: "eth0", InterfaceMAC: "02:00:00:00:00:01", SettingsSHA256: packetarchive.Digest([]byte("bench")), StartedAt: start})
				require(b, err)
				for k := range packets {
					frame := frames[k%len(frames)]
					require(b, pending.Recorder.Write(gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(k) * 20 * time.Microsecond), CaptureLength: len(frame), Length: len(frame)}, frame, nil))
				}
				drops := uint64(0)
				require(b, pending.Seal(start.Add(time.Second), "rotation", &drops))
			}
			b.SetBytes(packets * int64(len(frames[0])))
			controller := &agent.PacketArchiveController{Spool: spool, WAL: wal, Config: config.Config{PacketCodec: "zstd"}}
			client := p.client(b, address, "bench_probe")
			run, stop := context.WithCancel(b.Context())
			done := make(chan error, 1)
			b.ResetTimer()
			go func() { done <- controller.Upload(run, client) }()
			for {
				remaining, err := spool.Unconfirmed()
				require(b, err)
				if remaining == 0 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			b.StopTimer()
			stop()
			require(b, <-done)
		})
	}
}
