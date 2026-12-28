package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/syslogdata"
)

const rawChunkBytes = 4096

type rawArchiveFrame struct {
	Schema       string    `json:"schema_version"`
	TenantID     string    `json:"tenant_id"`
	SensorID     string    `json:"sensor_id"`
	Registration string    `json:"registration_id"`
	BatchID      string    `json:"batch_id,omitempty"`
	EventID      string    `json:"event_id"`
	TraceID      string    `json:"trace_id"`
	SourceID     string    `json:"source_id,omitempty"`
	Generation   string    `json:"source_generation_id"`
	Sequence     string    `json:"source_sequence"`
	Stream       string    `json:"stream"`
	Format       string    `json:"format"`
	ObservedAt   time.Time `json:"observed_at"`
	ReceivedAt   time.Time `json:"received_at"`
	// Resent 表示补发，接收端按 event_id 去重。
	Resent bool   `json:"resent,omitempty"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"raw_bytes"`
	Part   int    `json:"part"`
	Parts  int    `json:"parts"`
	Raw    []byte `json:"raw_base64"`
}

// RawRecord 是一条待转发的原文。ReceivedAt 是平台收到的时间，对账按它划分小时。
type RawRecord struct {
	SensorID, Registration, BatchID, EventID, SourceID, Generation, Sequence, Stream, Format string
	ObservedAt, ReceivedAt                                                                   time.Time
	Payload                                                                                  []byte
}

// RawRecords 从接入批次取出采集器收到的原始字节。
func RawRecords(tenant string, batch *sensorv1.EventBatch, received time.Time) ([]RawRecord, error) {
	if batch == nil || contract.Validate(tenant, batch.SensorId, batch.SensorRegistrationId, batch) != nil {
		return nil, contract.ErrDeviceAlert
	}
	out := make([]RawRecord, 0, len(batch.Records))
	for _, record := range batch.Records {
		item := RawRecord{SensorID: batch.SensorId, Registration: batch.SensorRegistrationId, BatchID: batch.BatchId, EventID: record.EventId, Generation: record.SourceGenerationId,
			Sequence: strconv.FormatUint(record.Sequence, 10), Stream: batch.StreamId, Format: record.PayloadSchema, ObservedAt: record.ObservedAt.AsTime(), ReceivedAt: received.UTC(), Payload: record.Payload}
		if batch.StreamId == "logs" {
			decoded, raw, err := syslogdata.DecodeRecord(record.Payload)
			if err != nil {
				return nil, err
			}
			item.Payload, item.Format, item.Generation, item.SourceID, item.Sequence = raw, decoded.Binding.Format, decoded.SourceEpoch, decoded.Binding.SourceID, decoded.SourceSequence
		} else if record.PayloadSchema == contract.DeviceAlertSchema {
			device, err := contract.ReadDeviceAlertRecord(record.Payload)
			if err != nil {
				return nil, err
			}
			item.Payload, item.SourceID = device.Alert.Raw, device.PluginID
		}
		out = append(out, item)
	}
	return out, nil
}

func (s Sender) rawConnection(ctx context.Context, config Config) (net.Conn, func(), Outcome) {
	if !strings.HasPrefix(config.Kind, "syslog_") || !config.Accepts(RawArchiveStream) || config.Validate(s.Policy) != nil {
		return nil, nil, Outcome{State: "failed", Code: "invalid_config"}
	}
	return s.openSyslog(ctx, config)
}

func writeRawFrame(connection net.Conn, at time.Time, id string, message any, outcome *Outcome) bool {
	data, _ := json.Marshal(message)
	packet := fmt.Sprintf("<134>1 %s - StarBeacon - %s - \xef\xbb\xbf%s", at.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.999999Z07:00"), id, data)
	frame := strconv.Itoa(len(packet)) + " " + packet
	outcome.Frames++
	if n, err := connection.Write([]byte(frame)); err != nil || n != len(frame) {
		outcome.State, outcome.Code = "uncertain", "transport_result_unknown"
		return false
	}
	outcome.FramesWritten++
	return true
}

// SendRawArchive 逐条保留原始字节。大记录用固定分片及完整摘要供接收端复原。
func (s Sender) SendRawArchive(ctx context.Context, config Config, tenant string, records []RawRecord, resent bool) Outcome {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	connection, closeConnection, outcome := s.rawConnection(ctx, config)
	if connection == nil {
		return outcome
	}
	defer closeConnection()
	for _, item := range records {
		hash := sha256.Sum256(item.Payload)
		msg := rawArchiveFrame{Schema: "raw.archive.v1", TenantID: tenant, SensorID: item.SensorID, Registration: item.Registration, BatchID: item.BatchID, EventID: item.EventID, TraceID: item.EventID,
			SourceID: item.SourceID, Generation: item.Generation, Sequence: item.Sequence, Stream: item.Stream, Format: item.Format, ObservedAt: item.ObservedAt, ReceivedAt: item.ReceivedAt, Resent: resent,
			SHA256: hex.EncodeToString(hash[:]), Size: len(item.Payload), Parts: (len(item.Payload) + rawChunkBytes - 1) / rawChunkBytes}
		for offset := 0; offset < len(item.Payload); offset += rawChunkBytes {
			msg.Part = offset/rawChunkBytes + 1
			msg.Raw = item.Payload[offset:min(offset+rawChunkBytes, len(item.Payload))]
			if !writeRawFrame(connection, msg.ObservedAt, "raw_event", msg, &outcome) {
				return outcome
			}
		}
	}
	outcome.State, outcome.Code = "transport_written", "storage_acknowledgment_unavailable"
	return outcome
}

// RawCheckpoint 告诉接收端一个小时内应当收到多少条事件。接收端按 received_at 归入小时，对不同的 event_id 计数后比较。
type RawCheckpoint struct {
	Schema   string    `json:"schema_version"`
	TenantID string    `json:"tenant_id"`
	Start    time.Time `json:"window_start"`
	End      time.Time `json:"window_end"`
	Events   int64     `json:"events"`
	Frames   int64     `json:"frames"`
}

func (s Sender) SendRawCheckpoints(ctx context.Context, config Config, items []RawCheckpoint) Outcome {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	connection, closeConnection, outcome := s.rawConnection(ctx, config)
	if connection == nil {
		return outcome
	}
	defer closeConnection()
	for _, item := range items {
		item.Schema = "raw.archive.checkpoint.v1"
		if !writeRawFrame(connection, time.Now(), "raw_checkpoint", item, &outcome) {
			return outcome
		}
	}
	outcome.State = "transport_written"
	return outcome
}
