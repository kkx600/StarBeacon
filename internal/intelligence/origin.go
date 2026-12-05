package intelligence

import (
	"bytes"
	"encoding/json"
	"strings"
)

// OriginEvidence 的组织来自上游原文。同步连接器、平台名称和本地维护人不能证明来源独立。
type OriginEvidence struct{ Organization, Digest string }

func ArchiveOrigins(format string, pages [][]byte) (map[[2]string]OriginEvidence, error) {
	out := map[[2]string]OriginEvidence{}
	put := func(v Version, org, digest string) error {
		if !uuidPattern.MatchString(org) {
			org = ""
		}
		key := [2]string{v.UpstreamID, v.Version}
		e := OriginEvidence{org, digest}
		if prev, ok := out[key]; ok && prev != e {
			return ErrInput
		}
		out[key] = e
		return nil
	}
	for _, page := range pages {
		if !validDocument(page) {
			return nil, ErrInput
		}
		switch format {
		case STIX:
			var envelope struct {
				Objects []json.RawMessage `json:"objects"`
			}
			if json.Unmarshal(page, &envelope) != nil || envelope.Objects == nil {
				return nil, ErrInput
			}
			for _, object := range envelope.Objects {
				var item struct {
					stixObject
					Creator string `json:"created_by_ref"`
				}
				if json.Unmarshal(object, &item) != nil {
					return nil, ErrInput
				}
				if item.Type != "indicator" {
					continue
				}
				v, err := item.version()
				if err != nil {
					return nil, err
				}
				org, _ := strings.CutPrefix(item.Creator, "identity--")
				if !strings.HasPrefix(item.Creator, "identity--") {
					org = ""
				}
				if err := put(v, org, canonicalOriginDigest(object)); err != nil {
					return nil, err
				}
			}
		case MISP:
			if err := mispOrigins(page, "", 0, put); err != nil {
				return nil, err
			}
		default:
			return nil, ErrInput
		}
	}
	return out, nil
}

func canonicalOriginDigest(raw []byte) string {
	var value any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&value) != nil {
		return ""
	}
	return Hash(value)
}

func mispOrigins(raw []byte, org string, depth int, put func(Version, string, string) error) error {
	raw = bytes.TrimSpace(raw)
	if depth > 12 || len(raw) == 0 {
		return ErrInput
	}
	if raw[0] == '[' {
		var entries []json.RawMessage
		if json.Unmarshal(raw, &entries) != nil {
			return ErrInput
		}
		for _, v := range entries {
			if err := mispOrigins(v, org, depth+1, put); err != nil {
				return err
			}
		}
		return nil
	}
	var node struct {
		Response   json.RawMessage `json:"response"`
		Event      json.RawMessage `json:"Event"`
		Attributes json.RawMessage `json:"Attribute"`
		Orgc       *struct {
			UUID string `json:"uuid"`
		} `json:"Orgc"`
	}
	if json.Unmarshal(raw, &node) != nil {
		return ErrInput
	}
	if node.Orgc != nil {
		org = node.Orgc.UUID
	}
	for _, child := range []json.RawMessage{node.Response, node.Event, node.Attributes} {
		if child != nil {
			return mispOrigins(child, org, depth+1, put)
		}
	}
	var f Feed
	if err := readMISP(&f, raw, 0); err != nil || len(f.Versions) != 1 {
		return ErrInput
	}
	return put(f.Versions[0], org, canonicalOriginDigest(raw))
}
