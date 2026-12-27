//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/ingest"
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
	if os.Getenv("SB_MODE") != "development" || os.Getenv("SB_MIGRATION_DATABASE_URL") == "" {
		b.Skip("仅在独立开发依赖中运行")
	}
	ctx := b.Context()
	p := &pipelineBench{tenant: store.RandomID("bench_"), directory: b.TempDir()}
	var err error
	p.owner, err = store.Open(ctx, os.Getenv("SB_MIGRATION_DATABASE_URL"))
	require(b, err)
	b.Cleanup(p.owner.Close)
	p.db, err = store.OpenPool(ctx, os.Getenv("SB_DATABASE_URL"), int32(benchSetting("CONNECTIONS", 16)))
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
	require(b, p.es.EnsurePolicy(ctx))
	require(b, admin.DevPKI(filepath.Join(p.directory, "pki"), nil))
	require(b, admin.Bootstrap(ctx, p.owner, p.tenant, "吞吐测量", p.tenant, store.Token(), "admin"))
	b.Cleanup(func() {
		deleteTenantEvents(b, p.es, p.tenant)
		clean, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		require(b, p.owner.TenantTx(clean, p.tenant, func(tx pgx.Tx) error {
			for _, table := range []string{"alert_pipeline_samples", "ingest_source_receipts", "operation_audits", "login_audits", "retention_policies", "routes", "sensors", "users"} {
				if _, err := tx.Exec(clean, "DELETE FROM "+table+" WHERE tenant_id=$1", p.tenant); err != nil {
					return fmt.Errorf("%s: %w", table, err)
				}
			}
			_, err := tx.Exec(clean, "DELETE FROM tenants WHERE id=$1", p.tenant)
			return err
		}))
	})
	return p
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
	}{{"context", 500}, {"context", 20}, {"alerts", 100}, {"alerts", 1}} {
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
	for _, load := range []struct{ sensors, records int }{{1, 500}, {16, 500}, {64, 20}} {
		b.Run(fmt.Sprintf("sensors-%d-records-%d", load.sensors, load.records), func(b *testing.B) {
			p := newPipelineBench(b)
			pki := filepath.Join(p.directory, "pki")
			server, err := transport.TLS(filepath.Join(pki, "ca.crt"), filepath.Join(pki, "server.crt"), filepath.Join(pki, "server.key"), true)
			require(b, err)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require(b, err)
			grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(server)), grpc.MaxRecvMsgSize(4<<20))
			sensorv1.RegisterSensorServiceServer(grpcServer, &ingest.Server{DB: p.db, Bus: p.queue})
			go func() { _ = grpcServer.Serve(listener) }()
			defer grpcServer.Stop()
			batches := make([][]*sensorv1.EventBatch, load.sensors)
			clients := make([]sensorv1.SensorServiceClient, load.sensors)
			for i := range load.sensors {
				name := fmt.Sprintf("bench_%d", i)
				id := p.sensor(b, name)
				identity, err := transport.TLS(filepath.Join(pki, "ca.crt"), filepath.Join(p.directory, name, "agent.crt"), filepath.Join(p.directory, name, "agent.key"), false)
				require(b, err)
				connection, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(identity)))
				require(b, err)
				defer connection.Close()
				clients[i] = sensorv1.NewSensorServiceClient(connection)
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
