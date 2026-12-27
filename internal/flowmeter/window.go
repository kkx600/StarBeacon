// Package flowmeter 计量同一观测点的双向 L3 字节，分类修订保留原始计数。
package flowmeter

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
)

const Interval = 5 * time.Second
const CorrectionWindow = 15 * time.Minute
const MaxRows = 128
const MaxPayload = 128 * 1024

var ErrWindow = errors.New("应用计量窗口无效")

type Label struct {
	Product     string `json:"product,omitempty"`
	ProductName string `json:"product_name,omitempty"`
	Category    string `json:"category,omitempty"`
	Status      string `json:"status"`
}

type Bucket struct {
	A netip.Addr `json:"endpoint_a,omitempty"`
	B netip.Addr `json:"endpoint_b,omitempty"`
	Label
	AToB    uint64 `json:"a_to_b,string"`
	BToA    uint64 `json:"b_to_a,string"`
	Packets uint64 `json:"packets,string"`
	Active  uint64 `json:"active,string"`
	New     uint64 `json:"new,string"`
}

type Window struct {
	Interface string    `json:"interface"`
	Epoch     string    `json:"meter_epoch"`
	Start     time.Time `json:"start"`
	Sequence  int64     `json:"sequence"`
	Revision  int64     `json:"revision"`
	Limited   bool      `json:"limited"`
	Drops     *uint64   `json:"drops,string"`
	Rows      []Bucket  `json:"rows"`
}

func (w Window) End() time.Time { return w.Start.Add(Interval) }

func (w Window) Key(registration string) string {
	h := sha256.Sum256([]byte(registration + "\x00" + w.Epoch + "\x00" + w.Interface + "\x00" + strconv.FormatInt(w.Sequence, 10)))
	return hex.EncodeToString(h[:])
}

func (w Window) Totals() (Bucket, bool) {
	var total Bucket
	for _, row := range w.Rows {
		if row.AToB > math.MaxInt64-total.AToB || row.BToA > math.MaxInt64-total.BToA || row.Packets > math.MaxInt64-total.Packets ||
			row.Active > math.MaxInt64-total.Active || row.New > math.MaxInt64-total.New {
			return Bucket{}, false
		}
		total.add(row)
	}
	return total, total.AToB <= math.MaxInt64-total.BToA
}

func (b *Bucket) add(other Bucket) {
	b.AToB += other.AToB
	b.BToA += other.BToA
	b.Packets += other.Packets
	b.Active += other.Active
	b.New += other.New
}

func (w Window) Validate(now time.Time) error {
	if !ValidInterface(w.Interface) || !contract.ValidID(w.Epoch) || w.Start.IsZero() || !w.Start.Equal(w.Start.Truncate(Interval)) ||
		w.Start.After(now.Add(time.Minute)) || w.End().Before(now.Add(-180*24*time.Hour)) || w.Sequence != w.Start.Unix()/5 ||
		w.Revision < 1 || w.Rows == nil || len(w.Rows) > MaxRows || w.Drops != nil && *w.Drops > math.MaxInt64 {
		return ErrWindow
	}
	seen := make(map[struct {
		a, b netip.Addr
		Label
	}]struct{}, len(w.Rows))
	for _, row := range w.Rows {
		key := struct {
			a, b netip.Addr
			Label
		}{row.A, row.B, row.Label}
		if _, exists := seen[key]; exists || row.Packets == 0 || row.New > row.Active || row.Active > row.Packets || row.AToB+row.BToA < row.Packets {
			return ErrWindow
		}
		seen[key] = struct{}{}
		if row.Status == "other" {
			if !w.Limited || row.A.IsValid() || row.B.IsValid() || row.Product != "" || row.ProductName != "" || row.Category != "" {
				return ErrWindow
			}
			continue
		}
		if w.Limited && !row.A.IsValid() && !row.B.IsValid() && row.Label.valid() {
			continue // 超出明细行数后按应用合并的流量。
		}
		if !row.A.IsValid() || !row.B.IsValid() || row.A.Is4In6() || row.B.Is4In6() || row.A.Zone() != "" || row.B.Zone() != "" || row.A.Compare(row.B) > 0 || !row.Label.valid() {
			return ErrWindow
		}
	}
	if _, ok := w.Totals(); !ok {
		return ErrWindow
	}
	return nil
}

var interfaceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$`)

func ValidInterface(value string) bool { return interfaceName.MatchString(value) }

func (l Label) valid() bool {
	if l.Status == "candidate" {
		return contract.ValidID(l.Product) && contract.ValidID(l.Category) && len(l.ProductName) <= 512
	}
	return (l.Status == "unknown" || l.Status == "mixed") && l.Product == "" && l.ProductName == "" && l.Category == ""
}

func Read(raw []byte, now time.Time) (w Window, err error) {
	if len(raw) == 0 || len(raw) > MaxPayload {
		return w, ErrWindow
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&w) != nil || decoder.Decode(new(any)) != io.EOF {
		return w, ErrWindow
	}
	return w, w.Validate(now)
}

type Envelope struct {
	Tenant       string `json:"tenant_id"`
	Sensor       string `json:"sensor_id"`
	Registration string `json:"registration_id"`
	Domain       string `json:"network_domain"`
	Assignment   int64  `json:"assignment_revision"`
	Retention    int    `json:"retention_days"`
	Window       Window `json:"window"`
}
