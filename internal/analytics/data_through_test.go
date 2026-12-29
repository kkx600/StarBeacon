package analytics

import (
	"testing"
	"time"
)

func TestDataThroughFollowsTheSlowestSensor(t *testing.T) {
	end := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return end.Add(time.Duration(minutes) * time.Minute) }
	for name, tc := range map[string]struct {
		sensors  []SensorDelivery
		indexed  time.Time
		at       time.Time
		complete bool
		indexing bool
		states   []string
	}{
		"全部送齐":       {[]SensorDelivery{{"a", "甲", true, end.Add(-3 * time.Second)}, {"b", "乙", true, at(5)}}, at(5), end.Add(-3 * time.Second), true, false, nil},
		"离线与积压":      {[]SensorDelivery{{"b", "乙", false, at(-90)}, {"a", "甲", true, at(-10)}, {"c", "丙", true, at(1)}}, at(1), at(-90), false, false, []string{"offline", "backlog"}},
		"平台还没有处理完":   {[]SensorDelivery{{"a", "甲", true, at(1)}}, at(-4), at(-4), false, true, nil},
		"过去的时段后来已送齐": {[]SensorDelivery{{"a", "甲", false, at(600)}}, at(700), end, true, false, nil},
	} {
		got := MergeDelivery(end, tc.sensors, tc.indexed)
		if !got.Valid(end) || got.At == nil || !got.At.Equal(tc.at) || got.Complete != tc.complete || got.Indexing != tc.indexing || got.Count != len(tc.states) || len(got.Behind) != len(tc.states) {
			t.Errorf("%s：%+v", name, got)
			continue
		}
		for i, state := range tc.states {
			if got.Behind[i].State != state {
				t.Errorf("%s 的探针状态不正确：%+v", name, got.Behind)
			}
		}
	}
	var many []SensorDelivery
	for range 30 {
		many = append(many, SensorDelivery{"sensor_a", "甲", false, at(-60)})
	}
	if got := MergeDelivery(end, many, end); got.Count != 30 || len(got.Behind) != 10 || !got.Valid(end) {
		t.Error("落后的探针很多时没有限制明细", got.Count, len(got.Behind))
	}
	if got := MergeDelivery(end, nil, end); got.At != nil || got.Complete || !got.Valid(end) {
		t.Error("没有启用的探针时不应显示送齐", got)
	}
	late := end.Add(time.Second)
	for _, broken := range []*DataThrough{{Complete: true}, {At: &late, Complete: true}, {At: &end}, {At: &end, Count: 1, Behind: []SensorLag{{ID: "a", State: "lost", At: end}}}} {
		if broken.Valid(end) {
			t.Error("接受了自相矛盾的结论", broken)
		}
	}
}
