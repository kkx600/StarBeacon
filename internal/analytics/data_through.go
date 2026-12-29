package analytics

import (
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
)

// lagTolerance 内的延迟属于正常的上报和入库间隔，不算没有送齐。
const lagTolerance = time.Minute

// DataThrough 说明统计期内的数据是否已全部入库。总览和报告的各项指标共用同一个结论。
type DataThrough struct {
	// At 是全部启用探针的数据都已入库的时刻，不晚于统计期末。没有启用的探针时为空。
	At *time.Time `json:"at"`
	// Complete 表示统计期内的数据已经送齐。
	Complete bool `json:"complete"`
	// Indexing 表示探针的数据已经到达，平台还没有处理完。
	Indexing bool `json:"indexing,omitempty"`
	// Behind 按落后程度排列，只列最落后的几台。Count 是全部没有送齐的探针数量。
	Behind []SensorLag `json:"behind,omitempty"`
	Count  int         `json:"count"`
}

type SensorLag struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// State 为 offline 时探针失去连接，为 backlog 时探针在线但仍有数据没有上传。
	State string    `json:"state"`
	At    time.Time `json:"at"`
}

// SensorDelivery 是一台启用探针的数据送达情况，At 之前的数据都已经由平台接收。
type SensorDelivery struct {
	ID, Name string
	Online   bool
	At       time.Time
}

const maxSensorLags = 10

// MergeDelivery 取最落后的时刻作为全部数据的完整时刻。sensors 按 At 从早到晚排列，indexed 之前的数据都已可以检索。
func MergeDelivery(end time.Time, sensors []SensorDelivery, indexed time.Time) *DataThrough {
	out := &DataThrough{}
	if len(sensors) == 0 {
		return out
	}
	at := end
	for _, sensor := range sensors {
		if sensor.At.Before(at) {
			at = sensor.At
		}
		if !sensor.At.Before(end.Add(-lagTolerance)) {
			continue
		}
		if out.Count++; len(out.Behind) < maxSensorLags {
			state := "offline"
			if sensor.Online {
				state = "backlog"
			}
			out.Behind = append(out.Behind, SensorLag{ID: sensor.ID, Name: sensor.Name, State: state, At: sensor.At})
		}
	}
	if indexed.Before(at) {
		at = indexed
	}
	out.Indexing = indexed.Before(end.Add(-lagTolerance))
	out.Complete = out.Count == 0 && !out.Indexing
	out.At = &at
	return out
}

func (v *DataThrough) Valid(end time.Time) bool {
	if v == nil {
		return true
	}
	if v.At == nil {
		return !v.Complete && !v.Indexing && v.Count == 0 && len(v.Behind) == 0
	}
	if v.At.IsZero() || v.At.After(end) || v.Count < len(v.Behind) || len(v.Behind) > maxSensorLags || v.Complete != (v.Count == 0 && !v.Indexing) {
		return false
	}
	for _, sensor := range v.Behind {
		if !contract.ValidID(sensor.ID) || sensor.State != "offline" && sensor.State != "backlog" || sensor.At.IsZero() || sensor.At.After(end) {
			return false
		}
	}
	return true
}
