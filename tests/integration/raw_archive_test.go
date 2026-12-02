//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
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
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestRawArchiveTLSPreservesFragmentsAndAdmitsOnlyConfiguredTenant(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 70*time.Second)
	defer stop()
	f, actor, foreign, _ := accountFixture(t, ctx)
	queue, err := bus.OpenNamespace(ctx, os.Getenv("SB_NATS_URL"), store.RandomID("rawarc_"))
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
	t.Cleanup(func() { deleteTenantEvents(t, es, actor.TenantID); deleteTenantEvents(t, es, foreign.TenantID) })
	signing := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(signing.Close)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(signing.Certificate())
	networks, err := outbound.ParseNetworks("127.0.0.0/8")
	require(t, err)
	policy := outbound.Policy{Roots: roots, PrivateNetworks: networks}
	vault, err := secrets.New(store.Token())
	require(t, err)
	active := true
	_, err = f.Runtime.SaveNotificationChannel(ctx, actor, store.ChannelChange{ID: "channel_raw_fixture", Name: "原文归档夹具", Kind: "syslog_tls", Enabled: &active,
		Streams: []string{notify.RawArchiveStream}, Connection: &notify.Config{Endpoint: listener.Addr().String()}}, vault, policy, "req_own_raw")
	require(t, err)
	archive, err := queue.JS.Stream(ctx, queue.StreamName(bus.RawArchive))
	require(t, err)
	indexer := &worker.Indexer{DB: f.Runtime, ES: es, Bus: queue}
	stamp := time.Now().UTC()
	payload := []byte(`{"timestamp":"` + stamp.Format(time.RFC3339Nano) + `","event_type":"flow","src_ip":"192.0.2.30","dest_ip":"198.51.100.30","extra":"` + strings.Repeat("原文", 1900) + `"}`)
	process := func(tenant string) string {
		day := stamp.Format("2006-01-02")
		digest := sha256.Sum256(payload)
		eventID := contract.EventID(tenant, "reg_raw_fixture", "source_fixture", 1, 0)
		batch := &sensorv1.EventBatch{SensorId: "probe_raw_fixture", SensorRegistrationId: "reg_raw_fixture", ProducerEpoch: "epoch_raw_fixture", StreamId: "context", SchemaVersion: "1.0", RouteToken: "fixture-route",
			Records: []*sensorv1.EventRecord{{Sequence: 1, EventId: eventID, SourceGenerationId: "source_fixture", SourceOffset: 1, EventTime: timestamppb.New(stamp), ObservedAt: timestamppb.New(stamp), EventType: "flow", PayloadSchema: "suricata.eve.v1", ContentType: "application/json", Payload: payload, RawSha256: digest[:], PayloadSha256: digest[:]}},
		}
		contract.Seal(batch)
		body, err := proto.Marshal(batch)
		require(t, err)
		encoded, err := json.Marshal(bus.Envelope{TenantID: tenant, Partition: day, Index: sharedEventIndex(t, "context", day), ReceivedAt: stamp, Batch: body})
		require(t, err)
		require(t, indexer.Process(ctx, encoded))
		return eventID
	}
	wanted := process(actor.TenantID)
	process(foreign.TenantID)
	if _, err := archive.GetLastMsgForSubject(ctx, queue.Subject(bus.RawArchiveSubject+foreign.TenantID)); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatal("未配置租户的原始日志进入归档队列", err)
	}
	if _, err := archive.GetLastMsgForSubject(ctx, queue.Subject(bus.RawArchiveSubject+actor.TenantID)); err != nil {
		t.Fatal(err)
	}
	// 首次连接在 TLS 握手前结束；相同目标恢复后应重新发送原批次。
	type outcome struct {
		body            []byte
		eventID, digest string
		frames          int
		err             error
	}
	read := make(chan outcome, 1)
	go func() {
		first, err := listener.Accept()
		if err != nil {
			read <- outcome{err: err}
			return
		}
		_ = first.Close()
		connection, err := listener.Accept()
		if err != nil {
			read <- outcome{err: err}
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(8 * time.Second))
		r := bufio.NewReader(tls.Server(connection, signing.TLS))
		var result outcome
		for {
			prefix, err := r.ReadString(' ')
			if err == io.EOF {
				break
			}
			if err != nil {
				result.err = err
				break
			}
			size, err := strconv.Atoi(strings.TrimSpace(prefix))
			if err != nil || size < 1 || size > 8192 {
				result.err = io.ErrUnexpectedEOF
				break
			}
			data := make([]byte, size)
			if _, err = io.ReadFull(r, data); err != nil {
				result.err = err
				break
			}
			_, body, ok := bytes.Cut(data, []byte("\xef\xbb\xbf"))
			var frame struct {
				Tenant string `json:"tenant_id"`
				Event  string `json:"event_id"`
				Digest string `json:"sha256"`
				Part   int    `json:"part"`
				Raw    []byte `json:"raw_base64"`
			}
			if !ok || json.Unmarshal(body, &frame) != nil || frame.Tenant != actor.TenantID || frame.Event != wanted || frame.Part != result.frames+1 {
				result.err = io.ErrUnexpectedEOF
				break
			}
			result.frames++
			result.body = append(result.body, frame.Raw...)
			result.eventID, result.digest = frame.Event, frame.Digest
		}
		read <- result
	}()
	run, cancel := context.WithCancel(ctx)
	finished := make(chan error, 1)
	n := &worker.Notifier{Bus: queue, DB: f.Runtime, Vault: vault, Sender: notify.Sender{Policy: policy}}
	go func() { finished <- n.Run(run) }()
	defer func() { cancel(); require(t, <-finished) }()
	eventually(t, ctx, "连接异常写入独立归档状态", func() bool {
		rows, err := f.Runtime.RawArchives(ctx, actor)
		return err == nil && len(rows) == 1 && rows[0].Code == "tls_verification_failed" && rows[0].LastWritten == nil
	})
	select {
	case result := <-read:
		hash := sha256.Sum256(payload)
		if result.err != nil || !bytes.Equal(result.body, payload) || result.frames < 2 || result.eventID != wanted || result.digest != hex.EncodeToString(hash[:]) {
			t.Fatalf("归档分帧复原失败：%v，帧数 %d，字节数 %d", result.err, result.frames, len(result.body))
		}
	case <-ctx.Done():
		t.Fatal("恢复连接后未收到原始日志")
	}
	eventually(t, ctx, "恢复后保存写入游标", func() bool {
		rows, err := f.Runtime.RawArchives(ctx, actor)
		return err == nil && len(rows) == 1 && rows[0].LastWritten != nil && rows[0].Sequence != "0"
	})
	rows, err := f.Runtime.RawArchives(ctx, foreign)
	require(t, err)
	if len(rows) != 0 {
		t.Fatal("原始归档探测泄露其他租户")
	}
}
