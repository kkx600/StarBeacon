package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	BatchID      string    `json:"batch_id"`
	EventID      string    `json:"event_id"`
	TraceID      string    `json:"trace_id"`
	SourceID     string    `json:"source_id,omitempty"`
	Generation   string    `json:"source_generation_id"`
	Sequence     string    `json:"source_sequence"`
	Stream       string    `json:"stream"`
	Format       string    `json:"format"`
	ObservedAt   time.Time `json:"observed_at"`
	SHA256       string    `json:"sha256"`
	Size         int       `json:"raw_bytes"`
	Part         int       `json:"part"`
	Parts        int       `json:"parts"`
	Raw          []byte    `json:"raw_base64"`
}

// SendRawArchive 逐条保留原始字节。大记录用固定分片及完整摘要供接收端复原。
func (s Sender) SendRawArchive(ctx context.Context, config Config, tenant string, batch *sensorv1.EventBatch) Outcome {
	if batch == nil || !strings.HasPrefix(config.Kind, "syslog_") || !config.Accepts(RawArchiveStream) ||
		config.Validate(s.Policy) != nil || contract.Validate(tenant, batch.SensorId, batch.SensorRegistrationId, batch) != nil {
		return Outcome{State: "failed", Code: "invalid_config"}
	}
	type original struct {
		payload                              []byte
		format, generation, source, sequence string
	}
	items := make([]original, 0, len(batch.Records))
	for _, record := range batch.Records {
		item := original{payload: record.Payload, format: record.PayloadSchema, generation: record.SourceGenerationId, sequence: strconv.FormatUint(record.Sequence, 10)}
		if batch.StreamId == "logs" {
			decoded, raw, err := syslogdata.DecodeRecord(record.Payload)
			if err != nil {
				return Outcome{State: "failed", Code: "invalid_raw_record"}
			}
			item = original{payload: raw, format: decoded.Binding.Format, generation: decoded.SourceEpoch, source: decoded.Binding.SourceID, sequence: decoded.SourceSequence}
		} else if record.PayloadSchema == contract.DeviceAlertSchema {
			device, err := contract.ReadDeviceAlertRecord(record.Payload)
			if err != nil {
				return Outcome{State: "failed", Code: "invalid_raw_record"}
			}
			item.payload, item.source = device.Alert.Raw, device.PluginID
		}
		items = append(items, item)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	connection, closeConnection, outcome := s.openSyslog(ctx, config)
	if connection == nil {
		return outcome
	}
	defer closeConnection()
	for index, item := range items {
		record := batch.Records[index]
		hash := sha256.Sum256(item.payload)
		msg := rawArchiveFrame{Schema: "raw.archive.v1", TenantID: tenant, SensorID: batch.SensorId, Registration: batch.SensorRegistrationId,
			BatchID: batch.BatchId, EventID: record.EventId, TraceID: record.EventId, SourceID: item.source, Generation: item.generation, Sequence: item.sequence,
			Stream: batch.StreamId, Format: item.format, ObservedAt: record.ObservedAt.AsTime(), SHA256: hex.EncodeToString(hash[:]), Size: len(item.payload),
			Parts: (len(item.payload) + rawChunkBytes - 1) / rawChunkBytes}
		stamp := msg.ObservedAt.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.999999Z07:00")
		for offset := 0; offset < len(item.payload); offset += rawChunkBytes {
			msg.Part = offset/rawChunkBytes + 1
			msg.Raw = item.payload[offset:min(offset+rawChunkBytes, len(item.payload))]
			data, _ := json.Marshal(msg)
			packet := fmt.Sprintf("<134>1 %s - StarBeacon - raw_event - \xef\xbb\xbf%s", stamp, data)
			frame := strconv.Itoa(len(packet)) + " " + packet
			outcome.Frames++
			if n, err := connection.Write([]byte(frame)); err != nil || n != len(frame) {
				outcome.State, outcome.Code = "uncertain", "transport_result_unknown"
				return outcome
			}
			outcome.FramesWritten++
		}
	}
	outcome.State, outcome.Code = "transport_written", "storage_acknowledgment_unavailable"
	return outcome
}
