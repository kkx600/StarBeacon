//go:build integration && soak

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/ingest"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/worker"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func soakSetting(name string, fallback int) int {
	var value int
	if _, err := fmt.Sscan(os.Getenv("SB_SOAK_"+name), &value); err == nil && value > 0 {
		return value
	}
	return fallback
}

// TestPipelineSoak 让大量探针长时间上报零散批次，观察积压、存储和内存是否持续增长，结束后逐条对账。
// 只在带 soak 标签时编译。SB_SOAK_MINUTES、SB_SOAK_SENSORS、SB_SOAK_EPS、SB_SOAK_REPLICAS 调整规模，每分钟输出一行 JSON。
func TestPipelineSoak(t *testing.T) {
	minutes, sensors, eps := soakSetting("MINUTES", 5), soakSetting("SENSORS", 200), soakSetting("EPS", 1000)
	budget := int64(soakSetting("STREAM_MIB", 2048)) << 20
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	directory, tenant := t.TempDir(), store.RandomID("soak_")
	pki := filepath.Join(directory, "pki")
	require(t, admin.DevPKI(pki, nil))
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "长稳测试", tenant, store.Token(), "admin"))
	db, err := store.OpenPool(ctx, f.RuntimeDSN, 32)
	require(t, err)
	defer db.Close()
	queue, err := bus.OpenNamespace(ctx, os.Getenv("SB_NATS_URL"), store.RandomID("soak_"))
	require(t, err)
	defer queue.Close()
	defer func() {
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		for _, name := range bus.StreamNames() {
			_ = queue.JS.DeleteStream(clean, queue.StreamName(name))
		}
	}()
	require(t, queue.Ensure(ctx, soakSetting("REPLICAS", 1), budget))
	_, err = queue.NotificationConsumer(ctx)
	require(t, err)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	defer deleteTenantEvents(t, es, tenant)
	vault, err := secrets.New(store.Token())
	require(t, err)

	run, stop := context.WithCancel(ctx)
	var services sync.WaitGroup
	defer services.Wait()
	defer stop()
	service := func(name string, start func(context.Context) error) {
		services.Go(func() {
			if err := start(run); err != nil && run.Err() == nil {
				fmt.Println(name, "提前退出：", err)
				t.Errorf("%s 提前退出：%v", name, err)
			}
		})
	}
	service("索引", (&worker.Indexer{Bus: queue, ES: es, DB: db}).Run)
	service("通知", (&worker.Notifier{Bus: queue, DB: db, Vault: vault, Sender: notify.Sender{}}).Run)
	service("历史清理", func(ctx context.Context) error {
		for ticker := time.NewTicker(time.Minute); ; {
			select {
			case <-ctx.Done():
				ticker.Stop()
				return nil
			case <-ticker.C:
				// 与正式程序一致，单次失败记录原因后下一分钟重试。
				if _, err := db.DrainHistory(ctx, 40*time.Second); err != nil && ctx.Err() == nil {
					fmt.Println("历史清理未完成：", err)
				}
			}
		}
	})
	address := serveIngest(t, pki, &ingest.Server{DB: db, Bus: queue})

	var sent, retries atomic.Int64
	var rate atomic.Int64
	rate.Store(int64(eps))
	var latencyMu sync.Mutex
	var latencies []time.Duration
	sending, finish := context.WithCancel(run)
	var probes sync.WaitGroup
	for i := range sensors {
		name := fmt.Sprintf("probe_%04d", i)
		id, err := admin.Provision(ctx, f.Owner, tenant, name, name, pki, filepath.Join(directory, name))
		require(t, err)
		_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO ingest_sources(tenant_id,id,kind,source_key,sensor_id,registration_id,network_domain,name,owner_id,state,revision,events_per_second,bytes_per_second,verified_at)
			SELECT $1,'source_'||$2::text,'eve','',$2,$3,'soak','长稳来源',id,'active',1,1000000,1073741824,now() FROM users WHERE tenant_id=$1 LIMIT 1`, tenant, id.SensorID, id.RegistrationID)
		require(t, err)
		identity, err := transport.TLS(filepath.Join(pki, "ca.crt"), filepath.Join(directory, name, "agent.crt"), filepath.Join(directory, name, "agent.key"), false)
		require(t, err)
		connection, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(identity)))
		require(t, err)
		defer connection.Close()
		client := sensorv1.NewSensorServiceClient(connection)
		// 告警占一成且立即上报；协议记录每半秒一批，与采集器的上报节奏一致。
		for stream, plan := range map[string]struct {
			share    float64
			interval time.Duration
			offset   int
		}{"alerts": {0.1, time.Second, 1 << 40}, "context": {0.9, 500 * time.Millisecond, 0}} {
			probes.Go(func() {
				var token string
				var routedAt time.Time
				next, owed := plan.offset, float64(i)/float64(sensors)
				ticker := time.NewTicker(plan.interval)
				defer ticker.Stop()
				for {
					select {
					case <-sending.Done():
						return
					case <-ticker.C:
					}
					owed += float64(rate.Load()) * plan.share * plan.interval.Seconds() / float64(sensors)
					count := min(int(owed), contract.MaxBatchRecords)
					if count == 0 {
						continue
					}
					owed -= float64(count)
					if time.Since(routedAt) > 10*time.Minute {
						route, err := client.GetRoute(run, &sensorv1.RouteRequest{StreamId: stream})
						if err != nil {
							retries.Add(1)
							continue
						}
						token, routedAt = route.Token, time.Now()
					}
					batch := eventBatch(id, stream, token, next, count)
					for {
						started := time.Now()
						err := uploadOnce(run, client, batch)
						if err == nil {
							latencyMu.Lock()
							latencies = append(latencies, time.Since(started))
							latencyMu.Unlock()
							break
						}
						if run.Err() != nil {
							return
						}
						retries.Add(1)
						time.Sleep(time.Second)
					}
					next += count
					sent.Add(int64(count))
				}
			})
		}
	}

	report := func(minute int) {
		row := map[string]any{"minute": minute, "at": time.Now().Format(time.TimeOnly), "sent": sent.Load(), "retries": retries.Load(), "goroutines": runtime.NumGoroutine()}
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		row["heap_mib"] = memory.HeapInuse >> 20
		latencyMu.Lock()
		if slices.Sort(latencies); len(latencies) > 0 {
			row["ingest_p95_ms"] = latencies[(len(latencies)-1)*95/100].Milliseconds()
		}
		latencies = latencies[:0]
		latencyMu.Unlock()
		for _, name := range []string{bus.Alerts, bus.Context, bus.Indexed, bus.Quarantine} {
			if stream, err := queue.JS.Stream(ctx, queue.StreamName(name)); err == nil {
				state := stream.CachedInfo().State
				row[name] = fmt.Sprintf("%d/%dKiB", state.Msgs, state.Bytes>>10)
			}
		}
		var size, receipts, wal int64
		// 用统计值估算行数。对大表逐行计数会占满磁盘，反过来拖慢被测的写入。
		_ = f.Owner.Pool.QueryRow(ctx, `SELECT pg_database_size(current_database())>>20,(SELECT n_live_tup FROM pg_stat_user_tables WHERE relname='ingest_source_receipts'),pg_wal_lsn_diff(pg_current_wal_lsn(),'0/0')::bigint>>20`).Scan(&size, &receipts, &wal)
		row["pg_mib"], row["receipts"], row["wal_mib"] = size, receipts, wal
		if count, err := soakCount(ctx, es, tenant); err == nil {
			row["indexed"] = count
		}
		encoded, _ := json.Marshal(row)
		fmt.Println(string(encoded))
	}
	for started, minute := time.Now(), 1; minute <= minutes; minute++ {
		// 每小时最后 5 分钟（短测为中段一分钟）按三倍速率突发。
		burst := minute%60 >= 55
		if minutes < 60 {
			burst = minute == (minutes+1)/2
		}
		rate.Store(int64(eps))
		if burst {
			rate.Store(int64(3 * eps))
		}
		// 按开始时间推算，统计耗时不会拉长总时长。
		time.Sleep(time.Until(started.Add(time.Duration(minute) * time.Minute)))
		report(minute)
	}
	finish()
	probes.Wait()
	for deadline := time.Now().Add(5 * time.Minute); ; time.Sleep(2 * time.Second) {
		count, err := soakCount(ctx, es, tenant)
		if err == nil && count == sent.Load() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("对账不一致：已确认 %d，已入库 %d，错误 %v", sent.Load(), count, err)
		}
	}
	report(minutes + 1)
	if t.Failed() {
		t.Fatal("运行期间有服务提前退出")
	}
}

func uploadOnce(ctx context.Context, client sensorv1.SensorServiceClient, batch *sensorv1.EventBatch) error {
	call, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	stream, err := client.UploadEvents(call)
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
	_ = stream.CloseSend()
	return contract.ValidateAck(batch, ack)
}

func soakCount(ctx context.Context, es *store.Elasticsearch, tenant string) (int64, error) {
	refresh, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(contract.SharedIndexPrefix+"*"), es.API.Indices.Refresh.WithContext(ctx))
	if err != nil {
		return 0, err
	}
	refresh.Body.Close()
	response, err := es.API.Count(es.API.Count.WithIndex(contract.SharedIndexPrefix+"*"), es.API.Count.WithQuery("tenant_id:"+tenant), es.API.Count.WithContext(ctx))
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	var result struct{ Count *int64 }
	if err = json.NewDecoder(response.Body).Decode(&result); err != nil || result.Count == nil {
		return 0, errors.Join(err, errors.New("计数响应无效"))
	}
	return *result.Count, nil
}
