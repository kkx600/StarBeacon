package packetanalysis

import (
	"archive/zip"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

type Result struct {
	Rows     *os.File
	ZIP      *os.File
	Artifact Artifact
	Hits     int
	Timing   []DirectionWindow
	Session  *packetarchive.TCPQualification
}

func (r *Result) Close() {
	for _, f := range []*os.File{r.Rows, r.ZIP} {
		if f != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}
}

type boundedOutput struct {
	target io.Writer
	left   int64
}

func (w *boundedOutput) Write(data []byte) (int, error) {
	if int64(len(data)) > w.left {
		return 0, ErrOutputLimit
	}
	n, err := w.target.Write(data)
	w.left -= int64(n)
	return n, err
}

// BuildResult 只接受全量完成的解析结果。ZIP 包含匹配包、逐包证据清单及版本，原始档案保持独立。
func BuildResult(ctx context.Context, staging string, input *os.File, source Source, request Input, parser Parser) (_ *Result, err error) {
	if input == nil || parser == nil {
		return nil, ErrIsolation
	}
	capture, err := OpenCapture(ctx, input, source.Kind == "archive")
	if err != nil {
		return nil, err
	}
	if (capture.ng != nil) != (source.Format == "pcapng") {
		return nil, ErrCapture
	}
	out := &Result{}
	defer func() {
		if err != nil {
			out.Close()
		}
	}()
	out.Rows, err = os.CreateTemp(staging, ".packet-analysis-rows-")
	if err != nil {
		return nil, err
	}
	out.ZIP, err = os.CreateTemp(staging, ".packet-analysis-zip-")
	if err != nil {
		return nil, err
	}
	captureFile, err := os.CreateTemp(staging, ".packet-analysis-capture-")
	if err != nil {
		return nil, err
	}
	defer captureFile.Close()
	defer os.Remove(captureFile.Name())
	exportMap, err := os.CreateTemp(staging, ".packet-analysis-map-")
	if err != nil {
		return nil, err
	}
	defer exportMap.Close()
	defer os.Remove(exportMap.Name())
	selected, err := newCaptureSubset(input, captureFile, exportMap, source.Format)
	if err != nil {
		return nil, err
	}
	encoder := json.NewEncoder(&boundedOutput{target: out.Rows, left: MaxResultBytes})
	windows := make(map[observationPoint]DirectionWindow)
	var ordinals []bool
	if request.IncludeDependencies {
		ordinals = make([]bool, MaxInputPackets+1)
	}
	filter := strings.TrimSpace(request.Filter)
	proof := newTCPProof(filter, request.IncludeDependencies)
	out.Hits, err = parser.Parse(ctx, input.Name(), filter, func(packet Packet) error {
		frame, raw, err := capture.Match(ctx, packet)
		if err != nil {
			return err
		}
		dependencies := packetDependencies(packet)
		if ordinals != nil {
			ordinals[frame.Ordinal] = true
			for _, dependency := range dependencies {
				ordinals[dependency] = true
			}
		} else if err := selected.add(ctx, frame); err != nil {
			return err
		}
		observeDirection(windows, frame)
		confirmPacketRanges(packet.Layers, raw, frame.LinkType)
		flows := networkFlows(packet.Layers)
		if err := proof.observe(frame, packet.Layers, flows); err != nil {
			return err
		}
		names := []string{}
		for _, layer := range packet.Layers {
			if layer.isProtocol && layer.Name != "" && layer.Name != "geninfo" && layer.Name != "frame" && !slices.Contains(names, layer.Name) {
				names = append(names, layer.Name)
			}
		}
		return encoder.Encode(ResultPacket{Frame: frame, Layers: packet.Layers, Protocols: names, Flows: flows,
			DependsOn: dependencies, ProtocolEvidence: qualifyProtocols(frame, packet.Layers, dependencies)})
	})
	if err != nil {
		return nil, err
	}
	mode, selectedCount := "matching_packets", out.Hits
	if ordinals != nil {
		mode = "matching_packets_with_reported_dependencies"
		selectedCount, err = copyExportDependencies(ctx, selected, input, source.Kind == "archive", ordinals, proof)
		if err != nil {
			return nil, err
		}
	}
	if proof != nil {
		value := proof.proof.Finish()
		out.Session = &value
	}
	if err := selected.finish(ctx); err != nil {
		return nil, err
	}
	for _, v := range windows {
		out.Timing = append(out.Timing, v)
	}
	slices.SortFunc(out.Timing, func(a, b DirectionWindow) int {
		if diff := cmp.Compare(a.Section, b.Section); diff != 0 {
			return diff
		}
		if diff := cmp.Compare(a.Interface, b.Interface); diff != 0 {
			return diff
		}
		return cmp.Compare(a.Direction, b.Direction)
	})
	hasher := sha256.New()
	output := &boundedOutput{target: io.MultiWriter(out.ZIP, hasher), left: MaxResultBytes}
	archive := zip.NewWriter(output)
	manifest, err := archive.Create("manifest.json")
	if err != nil {
		return nil, err
	}
	if err := json.NewEncoder(manifest).Encode(struct {
		Profile  string                          `json:"profile"`
		Filter   string                          `json:"filter_sha256"`
		Source   Source                          `json:"source"`
		Mode     string                          `json:"mode"`
		Hits     int                             `json:"matched_packets"`
		Exported int                             `json:"exported_packets"`
		Timing   []DirectionWindow               `json:"direction_timing,omitempty"`
		Session  *packetarchive.TCPQualification `json:"session_qualification,omitempty"`
	}{Profile, digest([]byte(filter)), source, mode, out.Hits, selectedCount, out.Timing, out.Session}); err != nil {
		return nil, err
	}
	if err := addZipFile(ctx, archive, "packets.ndjson", out.Rows); err != nil {
		return nil, err
	}
	if err := addZipFile(ctx, archive, "export-map.ndjson", exportMap); err != nil {
		return nil, err
	}
	if err := addZipFile(ctx, archive, "matches."+source.Format, captureFile); err != nil {
		return nil, err
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	out.Artifact = Artifact{Bytes: MaxResultBytes - output.left, SHA256: hex.EncodeToString(hasher.Sum(nil))}
	return out, nil
}

func copyExportDependencies(ctx context.Context, target *captureSubset, source *os.File, archive bool, ordinals []bool, proof *tcpSessionProof) (int, error) {
	reader, err := OpenCapture(ctx, source, archive)
	if err != nil {
		return 0, err
	}
	count := 0
	for ordinal, included := range ordinals {
		if !included {
			continue
		}
		frame, _, err := reader.readOrdinal(ctx, uint32(ordinal))
		if err != nil {
			return 0, err
		}
		if proof != nil && (capturePoint(frame) != proof.point || frame.Captured != frame.OriginalBytes || frame.CapturedAt == nil) {
			proof.proof.Exclude("reassembly_dependency_unconfirmed")
		}
		if err := target.add(ctx, frame); err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

func packetDependencies(packet Packet) []uint32 {
	var refs []uint32
	var visit func([]ProtocolNode)
	visit = func(nodes []ProtocolNode) {
		for _, node := range nodes {
			switch node.Name {
			case "ip.fragment", "ipv6.fragment", "tcp.segment":
				n, err := unsignedField(node.Display)
				if err == nil && n > 0 && n <= MaxInputPackets && n != packet.Ordinal {
					refs = append(refs, n)
				}
			}
			visit(node.Subfields)
		}
	}
	visit(packet.Layers)
	slices.Sort(refs)
	return slices.Compact(refs)
}

func addZipFile(ctx context.Context, archive *zip.Writer, name string, source *os.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return err
	}
	entry, err := archive.Create(name)
	if err != nil {
		return err
	}
	_, err = io.Copy(entry, contextInput{ctx: ctx, reader: source})
	return err
}

type contextInput struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextInput) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

type captureSubset struct {
	input    *os.File
	output   *boundedOutput
	mapping  *json.Encoder
	exported int
	cursor   *CaptureReader
	format   string
	size     int64
}

func newCaptureSubset(input *os.File, output, mapping io.Writer, format string) (*captureSubset, error) {
	info, err := input.Stat()
	if err != nil {
		return nil, err
	}
	w := &captureSubset{input: input, output: &boundedOutput{target: output, left: MaxResultBytes},
		mapping: json.NewEncoder(&boundedOutput{target: mapping, left: MaxExportMapBytes}), format: format, size: info.Size()}
	switch format {
	case "pcapng":
		w.cursor = &CaptureReader{raw: newCaptureBlockReader(input, info.Size()), section: -1}
	case "pcap":
		_, err = io.CopyN(w.output, io.NewSectionReader(input, 0, info.Size()), 24)
	default:
		err = ErrCapture
	}
	return w, err
}

func (w *captureSubset) add(ctx context.Context, frame Frame) error {
	start, err := strconv.ParseInt(frame.RecordOffset, 10, 64)
	if err != nil || start < 0 || start >= w.size {
		return ErrCapture
	}
	if w.format == "pcap" {
		length := 16 + int64(frame.Captured)
		_, err = io.CopyN(w.output, io.NewSectionReader(w.input, start, length), length)
	} else {
		if err := w.copyStructure(ctx, start); err != nil {
			return err
		}
		block, e := w.cursor.nextBlock()
		if e != nil || block.start != start || !block.isPacket() {
			return ErrCapture
		}
		_, err = io.CopyN(w.output, io.NewSectionReader(w.input, start, block.length), block.length)
	}
	if err != nil {
		return err
	}
	w.exported++
	return w.mapping.Encode(struct {
		Exported  int    `json:"exported_ordinal"`
		Input     uint32 `json:"input_ordinal"`
		Original  string `json:"original_ordinal"`
		Section   int    `json:"section_id"`
		Interface int    `json:"interface_id"`
		SHA256    string `json:"packet_sha256"`
	}{w.exported, frame.Ordinal, frame.Original, frame.Section, frame.Interface, frame.SHA256})
}

func (w *captureSubset) finish(ctx context.Context) error {
	if w.format == "pcapng" {
		return w.copyStructure(ctx, w.size)
	}
	return nil
}

func (w *captureSubset) copyStructure(ctx context.Context, stop int64) error {
	for w.cursor.recordOffset < stop {
		if err := ctx.Err(); err != nil {
			return err
		}
		block, err := w.cursor.nextBlock()
		if err != nil || w.cursor.recordOffset > stop {
			return ErrCapture
		}
		switch block.kind {
		case 0x0a0d0d0a:
			// 筛选后 section 的长度由未知标记表示，不能沿用原文件长度。
			section := make([]byte, block.length)
			if _, err = w.input.ReadAt(section, block.start); err == nil {
				for i := 16; i < 24; i++ {
					section[i] = 0xff
				}
				_, err = w.output.Write(section)
			}
		case 1:
			_, err = io.CopyN(w.output, io.NewSectionReader(w.input, block.start, block.length), block.length)
		}
		if err != nil {
			return err
		}
	}
	if w.cursor.recordOffset != stop {
		return ErrCapture
	}
	return nil
}
