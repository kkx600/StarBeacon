//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/worker"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type receivedFrame struct {
	Schema string    `json:"schema_version"`
	Event  string    `json:"event_id"`
	Resent bool      `json:"resent"`
	Raw    []byte    `json:"raw_base64"`
	Events int64     `json:"events"`
	Start  time.Time `json:"window_start"`
}

// syslogReceiver 按接收端的方式读取分帧。
type syslogReceiver struct {
	mu     sync.Mutex
	frames []receivedFrame
}

func (s *syslogReceiver) serve(listener net.Listener, config *tls.Config) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			r := bufio.NewReader(tls.Server(connection, config))
			for {
				prefix, err := r.ReadString(' ')
				if err != nil {
					return
				}
				size, err := strconv.Atoi(strings.TrimSpace(prefix))
				if err != nil {
					return
				}
				data := make([]byte, size)
				if _, err := io.ReadFull(r, data); err != nil {
					return
				}
				_, body, _ := bytes.Cut(data, []byte("\xef\xbb\xbf"))
				var frame receivedFrame
				if json.Unmarshal(body, &frame) == nil {
					s.mu.Lock()
					s.frames = append(s.frames, frame)
					s.mu.Unlock()
				}
			}
		}()
	}
}

func (s *syslogReceiver) events(resent bool) map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for _, frame := range s.frames {
		if frame.Schema == "raw.archive.v1" && frame.Resent == resent {
			out[frame.Event]++
		}
	}
	return out
}

func (s *syslogReceiver) checkpoints() (out []receivedFrame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, frame := range s.frames {
		if frame.Schema == "raw.archive.checkpoint.v1" {
			out = append(out, frame)
		}
	}
	return out
}

// 缓冲溢出丢掉的原文由平台从检索库自动补发，逐小时数量一致后不再提示缺口；接收端收到每小时应有的数量。
func TestRawArchiveResendsWhatTheBufferDroppedAndReconciles(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 80*time.Second)
	defer stop()
	f, actor, foreign, _ := accountFixture(t, ctx)
	queue, err := bus.OpenNamespace(ctx, os.Getenv("SB_NATS_URL"), store.RandomID("rawres_"))
	require(t, err)
	t.Cleanup(queue.Close)
	t.Cleanup(func() {
		clean, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		for _, name := range bus.StreamNames() {
			require(t, queue.JS.DeleteStream(clean, queue.StreamName(name)))
		}
	})
	require(t, queue.Ensure(ctx, 1, 16<<20))
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, es.EnsurePolicy(ctx))
	t.Cleanup(func() { deleteTenantEvents(t, es, actor.TenantID) })
	signing := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(signing.Close)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	receiver := &syslogReceiver{}
	go receiver.serve(listener, signing.TLS)
	roots := x509.NewCertPool()
	roots.AddCert(signing.Certificate())
	networks, err := outbound.ParseNetworks("127.0.0.0/8")
	require(t, err)
	policy := outbound.Policy{Roots: roots, PrivateNetworks: networks}
	vault, err := secrets.New(store.Token())
	require(t, err)
	active := true
	const channel = "channel_resend"
	_, err = f.Runtime.SaveNotificationChannel(ctx, actor, store.ChannelChange{ID: channel, Name: "补发夹具", Kind: "syslog_tls", Enabled: &active,
		Streams: []string{notify.RawArchiveStream}, Connection: &notify.Config{Endpoint: listener.Addr().String()}}, vault, policy, "req_resend")
	require(t, err)
	indexer := &worker.Indexer{DB: f.Runtime, ES: es, Bus: queue}
	sequence := uint64(0)
	ingest := func() string {
		sequence++
		stamp := time.Now().UTC()
		payload := []byte(fmt.Sprintf(`{"timestamp":%q,"event_type":"flow","src_ip":"192.0.2.30","dest_ip":"198.51.100.30","n":%d}`, stamp.Format(time.RFC3339Nano), sequence))
		digest := sha256.Sum256(payload)
		id := contract.EventID(actor.TenantID, "reg_resend", "source_fixture", sequence, 0)
		batch := &sensorv1.EventBatch{SensorId: "probe_resend", SensorRegistrationId: "reg_resend", ProducerEpoch: "epoch_resend", StreamId: "context", SchemaVersion: "1.0", RouteToken: "fixture-route",
			Records: []*sensorv1.EventRecord{{Sequence: sequence, EventId: id, SourceGenerationId: "source_fixture", SourceOffset: sequence, EventTime: timestamppb.New(stamp), ObservedAt: timestamppb.New(stamp),
				EventType: "flow", PayloadSchema: "suricata.eve.v1", ContentType: "application/json", Payload: payload, RawSha256: digest[:], PayloadSha256: digest[:]}}}
		contract.Seal(batch)
		body, err := proto.Marshal(batch)
		require(t, err)
		day := stamp.Format("2006-01-02")
		encoded, err := json.Marshal(bus.Envelope{TenantID: actor.TenantID, Partition: day, Index: sharedEventIndex(t, "context", day), ReceivedAt: stamp, Batch: body})
		require(t, err)
		require(t, indexer.Process(ctx, encoded))
		return id
	}
	// 三条进入队列后被挤出缓冲，第四条仍在队列中。
	var dropped []string
	for range 3 {
		dropped = append(dropped, ingest())
	}
	archive, err := queue.JS.Stream(ctx, queue.StreamName(bus.RawArchive))
	require(t, err)
	require(t, archive.Purge(ctx))
	live := ingest()
	refresh, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(contract.SearchIndex("context")), es.API.Indices.Refresh.WithContext(ctx))
	require(t, err)
	refresh.Body.Close()
	run, cancel := context.WithCancel(ctx)
	finished := make(chan error, 1)
	n := &worker.Notifier{Bus: queue, DB: f.Runtime, Vault: vault, Sender: notify.Sender{Policy: policy}, ES: es}
	go func() { finished <- n.Run(run) }()
	defer func() { cancel(); require(t, <-finished) }()
	eventually(t, ctx, "缓冲外的原文自动补发", func() bool {
		got := receiver.events(true)
		for _, id := range dropped {
			if got[id] == 0 {
				return false
			}
		}
		return receiver.events(false)[live] == 1
	})
	end := time.Now().UTC().Truncate(time.Hour).Add(time.Hour)
	start := end.Add(-2 * time.Hour)
	reconcile := func() (sent, resent int64, resends []store.RawResend) {
		hours, resends, err := f.Runtime.RawArchiveHours(ctx, actor, channel, start, end)
		require(t, err)
		for _, hour := range hours {
			sent, resent = sent+hour.Sent, resent+hour.Resent
		}
		return sent, resent, resends
	}
	eventually(t, ctx, "补发完成后不再提示缺口", func() bool {
		rows, err := f.Runtime.RawArchives(ctx, actor)
		return err == nil && len(rows) == 1 && !rows[0].GapPossible && rows[0].LastWritten != nil
	})
	sent, resent, resends := reconcile()
	stored, err := es.RawEventCounts(ctx, actor.TenantID, start, end)
	require(t, err)
	total := int64(0)
	for _, count := range stored {
		total += count
	}
	if total != 4 || sent != 1 || resent < 3 || len(resends) != 1 || resends[0].Reason != "gap" || resends[0].State != "completed" || resends[0].Events < 3 {
		t.Fatalf("逐小时数量不一致：保存 %d 发送 %d 补发 %d %+v", total, sent, resent, resends)
	}
	// 人工按整点补发全部内容，同一渠道同时只进行一项。
	if _, err := f.Runtime.CreateRawResend(ctx, actor, channel, start.Add(time.Minute), end, "bad"); !errors.Is(err, store.ErrResendWindow) {
		t.Fatal("接受了非整点的时间", err)
	}
	if _, err := f.Runtime.CreateRawResend(ctx, foreign, channel, start, end, "foreign"); err == nil {
		t.Fatal("其他组织创建了补发")
	}
	before := len(receiver.events(true))
	manual, err := f.Runtime.CreateRawResend(ctx, actor, channel, start, end, "manual")
	require(t, err)
	eventually(t, ctx, "人工补发完成", func() bool {
		_, resent, resends := reconcile()
		return resends[0].ID == manual.ID && resends[0].State == "completed" && resends[0].Events == 4 && resent == 4
	})
	if got := receiver.events(true); got[live] != 1 || len(got) != 4 || before < 3 {
		t.Fatal("人工补发的内容不完整", got)
	}
	if err := f.Runtime.CancelRawResend(ctx, actor, channel, manual.ID, "late"); !errors.Is(err, store.ErrConflict) {
		t.Fatal("已完成的补发不能取消", err)
	}
	// 小时结束后告知接收端应有的数量，只发送一次。
	_, err = f.Owner.Pool.Exec(ctx, `UPDATE raw_archive_hours SET hour=hour-interval '3 hours' WHERE tenant_id=$1 AND events>0`, actor.TenantID)
	require(t, err)
	eventually(t, ctx, "接收端收到核对数量", func() bool {
		items := receiver.checkpoints()
		return len(items) == 1 && items[0].Events == 1 && items[0].Start.Before(start)
	})
	time.Sleep(3 * time.Second)
	if items := receiver.checkpoints(); len(items) != 1 {
		t.Fatal("核对数量重复发送", len(items))
	}
}
