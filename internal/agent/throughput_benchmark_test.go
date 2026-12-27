package agent

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/contract"
)

// BenchmarkEVEToConfirmedQueue 测量单台采集器读取、落盘、取批到确认回收的速度，不含网络。
// TMPDIR 应指向真实磁盘，内存盘会掩盖刷盘开销。
func BenchmarkEVEToConfirmedQueue(b *testing.B) {
	const events = 20_000
	directory := b.TempDir()
	path := filepath.Join(directory, "eve.json")
	file, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	output := bufio.NewWriter(file)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for i := range events {
		fmt.Fprintf(output, `{"timestamp":%q,"event_type":"http","flow_id":%d,"src_ip":"10.0.%d.%d","dest_ip":"198.51.100.7","proto":"TCP","http":{"hostname":"host-%d.example.test","url":"/api/%d","status":200},"padding":"%0700d"}`+"\n", now, i, i>>8&255, i&255, i%1000, i, i)
	}
	if err = output.Flush(); err != nil {
		b.Fatal(err)
	}
	if err = file.Close(); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		b.StopTimer()
		wal, err := OpenWAL(filepath.Join(b.TempDir(), "agent.db"), "tenant", "sensor", "registration", 1<<30)
		if err != nil {
			b.Fatal(err)
		}
		reader := &EVEReader{WAL: wal, Path: path, Route: func(context.Context, string) (string, error) { return "route", nil }}
		b.StartTimer()
		uploaded := make(chan error, 1)
		go func() {
			for confirmed := 0; confirmed < events; {
				batch, err := wal.Next("context")
				if err != nil {
					uploaded <- err
					return
				}
				if batch == nil {
					time.Sleep(time.Millisecond)
					continue
				}
				ack := &sensorv1.IngestAck{BatchId: batch.BatchId, ProducerEpoch: batch.ProducerEpoch, AcceptedRanges: contract.Ranges(batch.Records), Status: sensorv1.AckStatus_ACK_STATUS_ACCEPTED, SensorRegistrationId: batch.SensorRegistrationId, StreamId: batch.StreamId, BatchSha256: batch.BatchSha256}
				if err = wal.Confirm(batch, ack); err != nil {
					uploaded <- err
					return
				}
				confirmed += len(batch.Records)
			}
			uploaded <- nil
		}()
		for {
			before := reader.source
			if err = reader.Poll(b.Context()); err != nil {
				b.Fatal(err)
			}
			if reader.source == before {
				break
			}
		}
		if err = <-uploaded; err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		reader.Close()
		wal.Close()
		b.StartTimer()
	}
	b.ReportMetric(float64(events*b.N)/b.Elapsed().Seconds(), "events/s")
}
