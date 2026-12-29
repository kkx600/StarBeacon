package flowmeter

import (
	"encoding/binary"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"
)

// referenceMeter 是逐包读写三张表的直观写法，用来核对优化后的计量结果。
type referenceMeter struct {
	*Meter
	sessions map[Flow]flowSession
	rows     map[int64]map[flowSample]sampleCount
}

func (m *referenceMeter) Observe(raw []byte, wire int, stamp time.Time) {
	data, ok := measure(raw, wire, nil)
	start := stamp.UTC().Truncate(Interval)
	if !ok || start.Before(m.closedUntil) {
		return
	}
	window := m.windows[start.Unix()]
	if window == nil {
		window = &tally{start: start}
		m.windows[start.Unix()], m.rows[start.Unix()] = window, map[flowSample]sampleCount{}
	}
	if window.revision > 0 {
		return
	}
	session, point := m.sessions[data.flow], stamp.UnixNano()
	seen := data.flow.Protocol != 0 && point >= session.epoch
	fresh := seen && (session.epoch == 0 || point-session.last > int64(sessionIdle) || data.syn && (session.closed || session.synSequence != data.sequence))
	if fresh {
		session = flowSession{epoch: point, synSequence: data.sequence, label: Label{Status: "unknown"}}
	}
	key := flowSample{flow: data.flow}
	if seen {
		key.epoch = session.epoch
	}
	value, found := m.rows[start.Unix()][key]
	if !found {
		value.Label = Label{Status: "unknown"}
		if seen {
			value.Label = session.label
		}
	}
	if seen {
		session.last, session.closed = max(point, session.last), session.closed || data.closing
		m.sessions[data.flow] = session
	}
	value.Count.count(data, seen && !found, fresh)
	m.rows[start.Unix()][key], window.changed = value, true
}

func (m *referenceMeter) Classify(flow Flow, stamp time.Time, label Label) bool {
	session, ok := m.sessions[flow]
	point := stamp.UnixNano()
	if !ok || point < session.epoch-int64(time.Second) || point > session.last+int64(time.Second) {
		return false
	}
	if session.label.Status == "mixed" || session.label.Status == "candidate" && (label.Product != session.label.Product || label.Category != session.label.Category) {
		label = Label{Status: "mixed"}
	}
	if session.label == label {
		return true
	}
	session.label = label
	m.sessions[flow] = session
	for start, rows := range m.rows {
		if value, exists := rows[flowSample{flow, session.epoch}]; exists {
			value.Label = label
			rows[flowSample{flow, session.epoch}] = value
			m.windows[start].changed = true
		}
	}
	return true
}

func (m *referenceMeter) Flush(at time.Time) []Window {
	for start, window := range m.windows {
		window.rows = map[flowSample]*sampleCount{}
		for key, value := range m.rows[start] {
			window.rows[key] = &value
		}
	}
	out := m.Meter.Flush(at, nil)
	for flow, session := range m.sessions {
		if at.UnixNano()-session.last > int64(sessionRetention) {
			delete(m.sessions, flow)
		}
	}
	for start := range m.rows {
		if m.windows[start] == nil {
			delete(m.rows, start)
		}
	}
	return out
}

func randomFrame(r *rand.Rand) []byte {
	raw := fixtureFrame(r.IntN(2) == 0, 40)
	raw[14+9] = []byte{6, 6, 6, 17, 1}[r.IntN(5)]
	host := byte(r.IntN(6))
	if raw[14+12] == 192 {
		raw[14+15] = host
	} else {
		raw[14+19] = host
	}
	binary.BigEndian.PutUint32(raw[14+20+4:], uint32(r.IntN(3)))
	raw[14+20+13] = []byte{0x10, 0x10, 0x10, 0x02, 0x12, 0x11, 0x04}[r.IntN(7)]
	return raw
}

func TestMeterMatchesTheReference(t *testing.T) {
	for seed := range uint64(40) {
		r := rand.New(rand.NewPCG(seed, 9))
		at := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)
		meter := New("eth0", "run")
		reference := &referenceMeter{Meter: New("eth0", "run"), sessions: map[Flow]flowSession{}, rows: map[int64]map[flowSample]sampleCount{}}
		meter.Coverage(at, nil)
		reference.Coverage(at, nil)
		next := at.Add(Interval)
		for step := range 4000 {
			at = at.Add(time.Duration(r.IntN(40)) * time.Millisecond)
			if r.IntN(700) == 0 {
				at = at.Add(time.Duration(r.IntN(200)) * time.Second)
			}
			raw := randomFrame(r)
			// 报文时间可能略早于前一个，也可能落在已经上报的时间窗。
			stamp := at.Add(-time.Duration(r.IntN(30)) * time.Millisecond)
			if r.IntN(200) == 0 {
				stamp = at.Add(-time.Duration(r.IntN(9)) * time.Second)
			}
			for range 1 + r.IntN(4) {
				meter.Observe(raw, 54, nil, stamp)
				reference.Observe(raw, 54, stamp)
			}
			if data, ok := measure(raw, 54, nil); ok && r.IntN(20) == 0 {
				label := Label{Product: []string{"a", "b"}[r.IntN(2)], ProductName: "应用", Category: "service", Status: "candidate"}
				if got, want := meter.Classify(data.flow, stamp, label), reference.Classify(data.flow, stamp, label); got != want {
					t.Fatal("识别结果的归属不一致", seed, step, got, want)
				}
			}
			if !at.Before(next) {
				got, want := meter.Flush(at, nil), reference.Flush(at)
				if !slices.EqualFunc(got, want, func(a, b Window) bool { return reflect.DeepEqual(a, b) }) {
					t.Fatalf("种子 %d 第 %d 步的时间窗不一致：\n%+v\n%+v", seed, step, got, want)
				}
				next = at.Truncate(Interval).Add(Interval)
			}
		}
		if len(meter.sessions) != len(reference.sessions) || meter.historySize < 0 {
			t.Error("会话数量不一致", len(meter.sessions), len(reference.sessions))
		}
	}
}

func BenchmarkObserve(b *testing.B) {
	r := rand.New(rand.NewPCG(1, 2))
	frames := make([][]byte, 20_000)
	for i := range frames {
		frames[i] = fixtureFrame(false, 40)
		binary.BigEndian.PutUint32(frames[i][14+12:], 10<<24|uint32(i))
	}
	meter, at := New("eth0", "run"), time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)
	for b.Loop() {
		raw := frames[r.IntN(len(frames))]
		for range 4 {
			meter.Observe(raw, 54, nil, at)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/4, "ns/包")
}
