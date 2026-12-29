package packetarchive

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/kkx600/StarBeacon/internal/packetpolicy"
)

type retentionFlowState struct {
	RetentionSession
	directions [2]directionPrefix
	synDir     int
	synSeq     uint32
	synSeen    bool
	synAt      time.Time
	protected  bool
	// rule 是匹配的自定义规则，kept 是按规则已经保留的字节数。
	rule    *packetpolicy.Rule
	kept    [2]uint64
	alert   bool
	plain   plainRetentionFlow
	ftpData bool
}

func (f *retentionFlowState) protocol() string {
	if f.directions[0].quicLong || f.directions[1].quicLong {
		return "quic"
	}
	for _, proto := range []string{"tls", "ssh", "http"} {
		if f.directions[0].kind == proto || f.directions[1].kind == proto {
			return proto
		}
	}
	if f.ftpData {
		return "ftp-data"
	}
	if kind := f.plain.protocol(); kind != "" {
		return kind
	}
	return f.Transport
}

type retentionMark struct {
	flow           int
	size           uint64
	offset         int64
	datagramOffset int64
	direction      int
	stamp          int64
	uncertain      bool
}

// CaptureVLAN 读取采集内核交付的独立 VLAN 标签。
func CaptureVLAN(options pcapgo.NgPacketOptions) *uint16 {
	for _, comment := range options.Comments {
		value, ok := strings.CutPrefix(comment, "StarBeacon: vlan_offload_id=")
		if !ok {
			continue
		}
		raw, _, _ := strings.Cut(value, ";")
		if parsed, err := strconv.ParseUint(raw, 10, 12); err == nil {
			tag := uint16(parsed)
			return &tag
		}
	}
	return nil
}

type retentionVisitor func(retentionMark, retentionFrame, []byte, gopacket.CaptureInfo, pcapgo.NgPacketOptions) error

// 两次扫描共用会话边界和载荷偏移计算。封段不为每个报文分配一条内存记录。
// 跟踪数达到上限后，新会话的报文按无法归类处理并原样保留，返回值 limited 说明出现过这种情况。
func walkRetention(ctx context.Context, source *os.File, c Capture, policy RetentionPolicy, classify bool, visit retentionVisitor) (flows []retentionFlowState, limited bool, err error) {
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return nil, false, err
	}
	reader, err := newSegmentReader(source, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		return nil, false, err
	}
	flows = make([]retentionFlowState, 0, min(c.Packets, maxSessionRecords))
	active := make(map[flowKey]int)
	var held *int
	if classify {
		held = new(int)
		*held = maxHeldBytes
	}
	for order := uint64(1); order <= c.Packets; order++ {
		if err = ctx.Err(); err != nil {
			return nil, false, err
		}
		data, info, options, e := reader.ZeroCopyReadPacketDataWithOptions()
		if e != nil {
			return nil, false, e
		}
		frame := retentionFlow(data, CaptureVLAN(options))
		stamp := info.Timestamp.UTC()
		mark := retentionMark{flow: -1, size: uint64(len(data)), stamp: stamp.UnixNano(), uncertain: frame.uncertain}
		index, exists := -1, false
		if frame.key.A.IsValid() {
			index, exists = active[frame.key]
			if !exists && len(flows) == maxTrackedSessions {
				index, limited, mark.uncertain = -1, true, true
			}
		}
		if index >= 0 {
			syn := frame.tcp.syn && !frame.tcp.ack
			newSession := !exists
			if exists {
				previous := &flows[index]
				newSession = syn && (!previous.synSeen || previous.synSeq != frame.tcp.seq || previous.synDir != frame.direction) ||
					frame.key.Transport == "udp" && stamp.Sub(previous.EndedAt) > 30*time.Second
				if newSession && len(flows) == maxTrackedSessions {
					// 复用端口的后续会话并入原记录，并标记缺口使其完整保留。
					newSession, limited = false, true
					for i := range previous.directions {
						previous.directions[i].gap, previous.directions[i].whole = true, true
					}
				}
			}
			if newSession {
				index = len(flows)
				active[frame.key] = index
				flows = append(flows, retentionFlowState{
					RetentionSession: RetentionSession{flowKey: frame.key, FirstPacket: order, StartedAt: stamp, EndedAt: stamp, PolicyRevision: policy.Revision},
					protected:        classify && policy.Listed(frame.key.A.Addr(), frame.key.B.Addr()),
				})
			}
			flow := &flows[index]
			if syn && !flow.synSeen {
				flow.synSeen, flow.synSeq, flow.synDir, flow.synAt = true, frame.tcp.seq, frame.direction, stamp
			}
			if stamp.Before(flow.StartedAt) {
				flow.StartedAt = stamp
			}
			if stamp.After(flow.EndedAt) {
				flow.EndedAt = stamp
			}
			flow.OriginalBytes += mark.size
			mark.flow, mark.direction = index, frame.direction
			prefix := &flow.directions[frame.direction]
			if frame.isTCP {
				mark.offset = prefix.observeTCP(frame.tcp, frame.payload, held, func(raw []byte) {
					flow.plain.tcp(frame.key, frame.direction, stamp, raw)
				})
			} else {
				mark.offset = prefix.udp(frame.payload)
				mark.datagramOffset = prefix.datagramBytes
				prefix.datagramBytes += int64(len(frame.payload))
				if classify {
					flow.plain.udp(frame.key, frame.direction, frame.payload)
				}
			}
			if frame.uncertain || info.Length > info.CaptureLength {
				prefix.gap, prefix.whole = true, true
			}
		}
		if err = visit(mark, frame, data, info, options); err != nil {
			return nil, false, err
		}
	}
	for i := range flows {
		for direction := range flows[i].directions {
			// 缺少的报文始终没有到达，协议无法确认。
			prefix := &flows[i].directions[direction]
			prefix.gap = prefix.gap || len(prefix.held) != 0
			prefix.held = nil
		}
	}
	return flows, limited, nil
}

func bindRetentionAlerts(flows []retentionFlowState, alerts []retentionAlert) {
	byTuple := make(map[flowKey][]int)
	for i, flow := range flows {
		key := flow.flowKey
		key.VLAN = ""
		byTuple[key] = append(byTuple[key], i)
	}
	for _, alert := range alerts {
		tuple := *alert.Key
		tuple.VLAN = ""
		for _, i := range byTuple[tuple] {
			flow := &flows[i]
			if alert.Key.VLAN != "" && alert.Key.VLAN != flow.VLAN {
				continue
			}
			if !alert.At.Before(flow.StartedAt.Add(-alertClockMargin)) && !alert.At.After(flow.EndedAt.Add(alertClockMargin)) {
				flow.alert = true
			}
		}
	}
}

// retains 先看自定义规则，没有匹配时按留存策略处理。
func retains(mark retentionMark, flow *retentionFlowState, policy RetentionPolicy) bool {
	if flow.rule == nil {
		return policy.Mode == RetentionFull || policy.Mode == RetentionSmart && retainSmart(mark, flow, policy)
	}
	switch flow.rule.Keep {
	case packetpolicy.KeepAll:
		return true
	case packetpolicy.KeepPrefix:
		// 按报文字节计数，不依赖序号，捕获前就已建立的长连接同样有上限。
		if flow.kept[mark.direction] >= uint64(flow.rule.Bytes) {
			return false
		}
		flow.kept[mark.direction] += mark.size
		return true
	}
	return false
}

func retainSmart(mark retentionMark, flow *retentionFlowState, policy RetentionPolicy) bool {
	prefix := &flow.directions[mark.direction]
	offset := mark.offset
	if flow.Protocol == "nfs" && flow.Transport == "udp" {
		offset = mark.datagramOffset
	}
	if offset < 0 || prefix.whole || prefix.unknown || prefix.gap && !prefix.settled() {
		return true
	}
	switch flow.Protocol {
	case "http":
		return !prefix.seenSYN || prefix.kind != "http" || offset < int64(policy.PlainBytes)
	case "smb", "ftp-data", "nfs":
		return !flow.plainKnown() || flow.Transport == "tcp" && !prefix.seenSYN || offset < int64(policy.PlainBytes)
	case "ssh", "tls":
		return prefix.kind != flow.Protocol || !prefix.settled() || offset < prefix.application+int64(*policy.EncryptedBytes)
	case "quic":
		return !prefix.quicLong || offset < int64(*policy.EncryptedBytes)
	default:
		return true
	}
}

// 窗口内按实测包速增长，在明确的内存上限处保留更多副本。
const maxMirrorEntries = 1 << 18

type mirrorEntry struct {
	digest mirrorDigest
	stamp  int64
}

type mirrorWindow struct {
	entries map[mirrorDigest]struct{}
	ring    []mirrorEntry
	first   int
	count   int
	last    int64
}

func (w *mirrorWindow) evict() {
	entry := w.ring[w.first]
	delete(w.entries, entry.digest)
	w.first = (w.first + 1) % len(w.ring)
	w.count--
}

// 较早保留的副本决定窗口；重复包不续期，时间乱序时保留该包。
func (w *mirrorWindow) duplicate(digest mirrorDigest, stamp, maxAge int64, preserve bool) bool {
	if stamp < w.last {
		return false
	}
	w.last = stamp
	for w.count > 0 && w.ring[w.first].stamp < stamp-maxAge {
		w.evict()
	}
	if _, exists := w.entries[digest]; exists {
		return !preserve
	}
	if w.entries == nil {
		w.entries = make(map[mirrorDigest]struct{})
	}
	if w.count == len(w.ring) {
		if len(w.ring) == maxMirrorEntries {
			w.evict()
		} else {
			grown := make([]mirrorEntry, min(max(256, len(w.ring)*2), maxMirrorEntries))
			if w.count > 0 {
				n := copy(grown, w.ring[w.first:])
				copy(grown[n:], w.ring[:w.first])
			}
			w.ring, w.first = grown, 0
		}
	}
	w.ring[(w.first+w.count)%len(w.ring)] = mirrorEntry{digest, stamp}
	w.count++
	w.entries[digest] = struct{}{}
	return false
}

// listedFlows 选出写入清单的会话。告警和名单内的会话优先，其次按字节数。索引按五元组定位，同一五元组的会话要么全部列出，要么全部合并计数。
func listedFlows(flows []retentionFlowState) map[flowKey]bool {
	if len(flows) <= maxSessionRecords {
		return nil
	}
	type candidate struct {
		key       flowKey
		preferred bool
		bytes     uint64
		sessions  int
	}
	positions := make(map[flowKey]int)
	var candidates []candidate
	for i := range flows {
		flow := &flows[i]
		at, exists := positions[flow.flowKey]
		if !exists {
			at = len(candidates)
			positions[flow.flowKey] = at
			candidates = append(candidates, candidate{key: flow.flowKey})
		}
		item := &candidates[at]
		item.preferred = item.preferred || flow.alert || flow.protected
		item.bytes += flow.OriginalBytes
		item.sessions++
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		if a.preferred != b.preferred {
			if a.preferred {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.bytes, a.bytes), flowOrder(a.key, b.key))
	})
	listed, left := make(map[flowKey]bool, maxSessionRecords), maxSessionRecords
	for _, item := range candidates {
		if item.sessions <= left {
			listed[item.key] = true
			left -= item.sessions
		}
	}
	return listed
}

// finishRetention 生成清单明细，未列出会话的字节计入汇总。
func finishRetention(flows []retentionFlowState, summary *RetentionSummary) []RetentionSession {
	listed := listedFlows(flows)
	sessions := make([]RetentionSession, 0, min(len(flows), maxSessionRecords))
	for i := range flows {
		flow := &flows[i]
		if listed != nil && !listed[flow.flowKey] {
			summary.OmittedSessions++
			summary.UnclassifiedBytes += flow.OriginalBytes
			summary.UnclassifiedRetainedBytes += flow.RetainedBytes
			continue
		}
		flow.State = retentionState(flow.OriginalBytes, flow.RetainedBytes)
		sessions = append(sessions, flow.RetentionSession)
	}
	return sessions
}

const retentionCommentPrefix = "StarBeacon 留存策略 "
const retentionCommentBytes = 512

// 选包结束后同步导出注释。固定长度的 PCAPNG 选项避免重写大段和变更报文偏移。
func writeRetentionComment(out *os.File, summary *RetentionSummary, marker string) error {
	raw, err := json.Marshal(summary)
	if err != nil || len(raw) > retentionCommentBytes {
		return ErrIntegrity
	}
	var header [8]byte
	if _, err = out.ReadAt(header[:], 0); err != nil {
		return err
	}
	size := binary.LittleEndian.Uint32(header[4:])
	if binary.LittleEndian.Uint32(header[:4]) != sectionBlock || size < 12 || size > maxSectionBytes {
		return ErrIntegrity
	}
	section := make([]byte, size)
	if _, err = out.ReadAt(section, 0); err != nil {
		return err
	}
	at := bytes.Index(section, []byte(marker))
	if at < 0 {
		return ErrIntegrity
	}
	_, err = out.WriteAt([]byte(retentionCommentPrefix+string(raw)+strings.Repeat(" ", retentionCommentBytes-len(raw))), int64(at))
	return err
}

func rewriteRetained(ctx context.Context, in, out *os.File, c Capture, flows []retentionFlowState,
	policy RetentionPolicy, summary *RetentionSummary, haveAlerts bool, limit int64,
) (Capture, []RetentionSession, error) {
	header := c
	header.Packets, header.PacketBytes, header.FirstPacketAt, header.LastPacketAt = 0, 0, nil, nil
	header.TruncatedPackets, header.VLANOffloadPackets = 0, 0
	header.Retention = nil
	marker := retentionCommentPrefix + strings.Repeat(" ", retentionCommentBytes)
	recorder, err := newRecorder(out, header, limit, marker)
	if err != nil {
		return c, nil, err
	}
	var mirrors mirrorWindow
	var hasher mirrorHasher
	dedupWindow := int64(time.Duration(*policy.DedupMillis) * time.Millisecond)
	_, _, err = walkRetention(ctx, in, c, policy, false, func(mark retentionMark, frame retentionFrame, data []byte,
		info gopacket.CaptureInfo, options pcapgo.NgPacketOptions,
	) error {
		if mark.flow < 0 {
			if policy.Mode == RetentionAlertOnly && !(mark.uncertain && haveAlerts) {
				return nil
			}
			summary.UnclassifiedRetainedBytes += mark.size
		} else {
			flow := &flows[mark.flow]
			preserve := flow.alert || flow.protected && policy.Mode != RetentionAlertOnly
			if !preserve && !retains(mark, flow, policy) {
				return nil
			}
			if policy.Mode == RetentionSmart {
				if dedupWindow > 0 && !mark.uncertain && info.Length == info.CaptureLength &&
					mirrors.duplicate(hasher.sum(frame), mark.stamp, dedupWindow, preserve) {
					summary.DuplicateBytes += mark.size
					return nil
				}
			}
			flow.RetainedBytes += mark.size
		}
		summary.RetainedBytes += mark.size
		return recorder.write(info, data, options, CaptureVLAN(options) != nil)
	})
	if err != nil {
		return c, nil, err
	}
	sessions := finishRetention(flows, summary)
	result, err := recorder.Seal(c.EndedAt, c.Termination, c.KernelDrops)
	if err != nil {
		return c, nil, err
	}
	result.Retention = summary
	if err = writeRetentionComment(out, summary, marker); err != nil {
		return c, nil, err
	}
	if err = ValidateRawFile(ctx, out, result); err != nil {
		return c, nil, err
	}
	return result, sessions, nil
}

func (s *Spool) finalizeRetention(ctx context.Context, row LocalRecord, raw *os.File) (Capture, []RetentionSession, *os.File, error) {
	capture := row.Capture
	plan := row.Seal
	if plan == nil {
		return capture, nil, raw, nil
	}
	if err := ValidateRawFile(ctx, raw, capture); err != nil {
		return capture, nil, nil, err
	}
	summary := plan.summary(capture)
	capture.Retention = &summary
	fallback := func(reason string) (Capture, []RetentionSession, *os.File, error) {
		summary.Mode, summary.Degradation, summary.Rules = RetentionFull, reason, 0
		summary.UnclassifiedBytes, summary.UnclassifiedRetainedBytes = capture.PacketBytes, capture.PacketBytes
		_, err := raw.Seek(0, io.SeekStart)
		return capture, nil, raw, err
	}
	if plan.rawFallback() {
		return fallback(plan.Degradation)
	}
	if !plan.Policy.Valid() || plan.AlertCutoff == 0 {
		return capture, nil, nil, ErrIntegrity
	}
	var alerts []retentionAlert
	untouched := plan.Policy.Mode == RetentionFull && len(plan.Policy.Rules) == 0
	if !untouched {
		var err error
		alerts, err = s.retentionAlerts(capture, plan.AlertCutoff)
		if errors.Is(err, errAlertGap) {
			return fallback(alertGap)
		}
		if err != nil {
			return capture, nil, nil, err
		}
	}
	flows, limited, err := walkRetention(ctx, raw, capture, plan.Policy, true,
		func(mark retentionMark, _ retentionFrame, _ []byte, _ gopacket.CaptureInfo, _ pcapgo.NgPacketOptions) error {
			if mark.flow < 0 {
				summary.UnclassifiedBytes += mark.size
			}
			return nil
		})
	if err != nil {
		return capture, nil, nil, err
	}
	if limited && summary.Degradation == "" {
		summary.Degradation = sessionBudget
	}
	bindRetentionAlerts(flows, alerts)
	bindFTPData(flows)
	for i := range flows {
		flows[i].Protocol = flows[i].protocol()
		flows[i].rule = plan.Policy.Match(flows[i].A, flows[i].B, flows[i].Transport, flows[i].Protocol)
	}
	if untouched {
		summary.UnclassifiedRetainedBytes = summary.UnclassifiedBytes
		for i := range flows {
			flows[i].RetainedBytes = flows[i].OriginalBytes
		}
		sessions := finishRetention(flows, &summary)
		_, err = raw.Seek(0, io.SeekStart)
		return capture, sessions, raw, err
	}
	summary.RetainedBytes = 0
	staged, err := os.CreateTemp(s.Dir, row.ID+".retained-")
	if err != nil {
		return capture, nil, nil, err
	}
	compacted, sessions, err := rewriteRetained(ctx, raw, staged, capture, flows, plan.Policy, &summary, len(alerts) != 0,
		(row.ReservedBytes-packetReservationOverhead)/3)
	if err != nil || summary.RetainedBytes == summary.OriginalBytes {
		_ = staged.Close()
		_ = os.Remove(staged.Name())
		if err != nil {
			return capture, nil, nil, err
		}
		_, err = raw.Seek(0, io.SeekStart)
		return capture, sessions, raw, err
	}
	return compacted, sessions, staged, nil
}
