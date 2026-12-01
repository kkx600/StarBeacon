package packetanalysis

import (
	"slices"
	"strings"
)

type ProtocolEvidence struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Fields int    `json:"fields"`
}

// 逐层状态来自实际解析树、捕获长度和重组引用。协议名只表示本帧有相应观测。
func qualifyProtocols(frame Frame, stack []ProtocolNode, dependencies []uint32) []ProtocolEvidence {
	var result []ProtocolEvidence
	partial := frame.Captured < frame.OriginalBytes || slices.ContainsFunc(stack, func(n ProtocolNode) bool {
		return n.Name == "_ws.malformed" || hasConflictingReassembly(n)
	})
	for _, layer := range stack {
		if !layer.isProtocol || layer.Name == "" || layer.Name == "geninfo" || layer.Name == "frame" || strings.HasPrefix(layer.Name, "_ws.") {
			continue
		}
		state := "observed"
		switch {
		case partial:
			state = "partial"
		case len(dependencies) > 0 && (layer.Range == nil || layer.Range.Status != "original_frame"):
			state = "reassembly_context"
		case layer.Name == "data" || len(layer.Subfields) == 0:
			state = "bytes_only"
		}
		result = append(result, ProtocolEvidence{Name: layer.Name, State: state, Fields: len(layer.Subfields)})
	}
	return result
}
