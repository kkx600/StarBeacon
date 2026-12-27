//go:build integration

package integration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/worker"
	"google.golang.org/protobuf/proto"
)

// 前四批写入互相等待，只有真正同时处理才能放行；第五批起不得突破上限。
func TestIndexerProcessesBatchesInParallelWithinLimit(t *testing.T) {
	if os.Getenv("SB_NATS_URL") == "" || os.Getenv("SB_ES_URL") == "" {
		t.Skip("仅在独立开发依赖中运行")
	}
	const limit, batches = 4, 12
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	upstream, err := url.Parse(os.Getenv("SB_ES_URL"))
	require(t, err)
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	var mu sync.Mutex
	active, highest := 0, 0
	together := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_bulk") {
			mu.Lock()
			active++
			if highest = max(highest, active); active == limit && highest == limit {
				select {
				case <-together:
				default:
					close(together)
				}
			}
			mu.Unlock()
			select {
			case <-together:
			case <-r.Context().Done():
			}
			defer func() {
				mu.Lock()
				active--
				mu.Unlock()
			}()
		}
		proxy.ServeHTTP(w, r)
	}))
	defer server.Close()
	queue, err := bus.OpenNamespace(ctx, os.Getenv("SB_NATS_URL"), store.RandomID("it_"))
	require(t, err)
	defer queue.Close()
	defer func() {
		clean, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		for _, name := range bus.StreamNames() {
			_ = queue.JS.DeleteStream(clean, queue.StreamName(name))
		}
	}()
	require(t, queue.Ensure(ctx, 1, 16<<20))
	es, err := store.OpenES(server.URL, "")
	require(t, err)
	id := transport.SensorIdentity{TenantID: store.RandomID("it_"), SensorID: "sensor_parallel", RegistrationID: store.RandomID("sr_")}
	defer deleteTenantEvents(t, es, id.TenantID)
	partition := time.Now().UTC().Format(time.DateOnly)
	for i := range batches {
		batch := eventBatch(id, "context", "route_parallel", i*3, 3)
		raw, err := proto.Marshal(batch)
		require(t, err)
		require(t, queue.Publish(ctx, "sb.events.context", batch.BatchId, bus.Envelope{TenantID: id.TenantID, Partition: partition, Index: sharedEventIndex(t, "context", partition), ReceivedAt: time.Now().UTC(), Batch: raw}))
	}
	run, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- (&worker.Indexer{Bus: queue, ES: es, Concurrency: limit}).Run(run) }()
	waitDrained(t, queue, bus.Context)
	stop()
	require(t, <-done)
	if highest != limit {
		t.Fatal("同时写入的批次数与上限不符", highest)
	}
}
