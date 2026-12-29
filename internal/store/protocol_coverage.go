package store

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/protocolcap"
)

// ProtocolCoverageQuery 限定参与汇总的探针。Group 为 ungrouped 时只看未分组的探针。
type ProtocolCoverageQuery struct {
	Group, Site, EngineVersion string
	// Protocol 不为空时，同时返回该协议在每台探针上的状态。
	Protocol string
}

func (q ProtocolCoverageQuery) valid() bool {
	return (q.Group == "" || q.Group == "ungrouped" || contract.ValidID(q.Group)) && len(q.Site) <= 128 && len(q.EngineVersion) <= 32 &&
		(q.Protocol == "" || protocolcap.ValidName(q.Protocol)) && !strings.ContainsAny(q.Site+q.EngineVersion, "\x00\r\n")
}

// ProtocolCoverage 汇总多台探针的协议能力。各状态的数量之和等于 Observed。
type ProtocolCoverage struct {
	ObservedAt time.Time `json:"observed_at"`
	// Sensors 是符合条件的启用探针数，Observed 是其中能力已核实的数量，其余列入 Unobserved。
	Sensors    int                      `json:"sensors"`
	Observed   int                      `json:"observed"`
	Unobserved []ProtocolCoverageSensor `json:"unobserved"`
	Versions   []ProtocolEngineVersion  `json:"versions"`
	Protocols  []ProtocolCoverageRow    `json:"protocols"`
	// Members 只在指定协议时返回。
	Members []ProtocolCoverageSensor `json:"members,omitempty"`
}

type ProtocolEngineVersion struct {
	Version string `json:"version"`
	Sensors int    `json:"sensors"`
}

type ProtocolCoverageRow struct {
	Protocol     string         `json:"protocol"`
	Name         string         `json:"name"`
	Recognition  map[string]int `json:"recognition"`
	Transactions map[string]int `json:"transactions"`
	OnlineRules  map[string]int `json:"online_rules"`
	// Verified 是在当前引擎和配置下登记过重放证据的探针数。
	Verified int `json:"verified"`
	// Missing 是已核实、但引擎目录中没有这个协议的探针数。
	Missing int `json:"missing"`
}

type ProtocolCoverageSensor struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Site          string `json:"site,omitempty"`
	EngineVersion string `json:"engine_version,omitempty"`
	// Code 说明能力为什么没有核实。
	Code         string `json:"code,omitempty"`
	Recognition  string `json:"recognition,omitempty"`
	Transactions string `json:"transactions,omitempty"`
	OnlineRules  string `json:"online_rules,omitempty"`
	Verified     bool   `json:"verified,omitempty"`
}

const maxCoverageMembers = 500

// ProtocolCoverage 按探针最近一次上报汇总协议能力，不把配置当作检测效果的证明。
func (p *Postgres) ProtocolCoverage(ctx context.Context, actor model.Principal, q ProtocolCoverageQuery) (ProtocolCoverage, error) {
	out := ProtocolCoverage{Unobserved: []ProtocolCoverageSensor{}, Versions: []ProtocolEngineVersion{}, Protocols: []ProtocolCoverageRow{}}
	if !q.valid() {
		return out, protocolcap.ErrQualification
	}
	err := p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, false, model.ErrUnauthenticated); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT s.id,s.name,s.site,COALESCE(s.health->'protocol_capabilities','null'),statement_timestamp(),
			ARRAY(SELECT DISTINCT q.protocol FROM protocol_qualifications q WHERE q.tenant_id=s.tenant_id AND q.sensor_id=s.id AND q.registration_id=s.registration_id AND q.expires_at>now()
				AND q.engine_sha256=s.health#>>'{protocol_capabilities,engine_sha256}' AND q.config_sha256=s.health#>>'{protocol_capabilities,config_sha256}')
			FROM sensors s WHERE s.tenant_id=$1 AND s.active AND ($2='' OR $2='ungrouped' AND s.group_id IS NULL OR s.group_id=$2) AND ($3='' OR s.site=$3) ORDER BY s.name,s.id`, actor.TenantID, q.Group, q.Site)
		if err != nil {
			return err
		}
		defer rows.Close()
		versions, protocols := map[string]int{}, map[string]*ProtocolCoverageRow{}
		for rows.Next() {
			var sensor ProtocolCoverageSensor
			var raw []byte
			var verified []string
			if err := rows.Scan(&sensor.ID, &sensor.Name, &sensor.Site, &raw, &out.ObservedAt, &verified); err != nil {
				return err
			}
			var report *protocolcap.Report
			if json.Unmarshal(raw, &report) != nil || report != nil && report.Validate() != nil {
				report = nil
			}
			observed := report != nil && report.State == "observed"
			if observed {
				versions[report.EngineVersion]++
			}
			if q.EngineVersion != "" && (!observed || report.EngineVersion != q.EngineVersion) {
				continue
			}
			out.Sensors++
			if !observed {
				sensor.Code = "not_reported"
				if report != nil {
					sensor.Code = report.ErrorCode
				}
				if len(out.Unobserved) < maxCoverageMembers {
					out.Unobserved = append(out.Unobserved, sensor)
				}
				continue
			}
			out.Observed++
			sensor.EngineVersion = report.EngineVersion
			for _, entry := range report.Protocols {
				row := protocols[entry.Protocol]
				if row == nil {
					row = &ProtocolCoverageRow{Protocol: entry.Protocol, Name: entry.Name, Recognition: map[string]int{}, Transactions: map[string]int{}, OnlineRules: map[string]int{}}
					protocols[entry.Protocol] = row
				}
				row.Recognition[entry.Recognition]++
				row.Transactions[entry.Transactions]++
				row.OnlineRules[entry.OnlineRules]++
				tested := slices.Contains(verified, entry.Protocol)
				if tested {
					row.Verified++
				}
				if entry.Protocol == q.Protocol {
					sensor.Recognition, sensor.Transactions, sensor.OnlineRules, sensor.Verified = entry.Recognition, entry.Transactions, entry.OnlineRules, tested
				}
			}
			if q.Protocol != "" && len(out.Members) < maxCoverageMembers {
				out.Members = append(out.Members, sensor)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for version, count := range versions {
			out.Versions = append(out.Versions, ProtocolEngineVersion{version, count})
		}
		slices.SortFunc(out.Versions, func(a, b ProtocolEngineVersion) int { return strings.Compare(b.Version, a.Version) })
		for _, row := range protocols {
			reported := 0
			for _, count := range row.Recognition {
				reported += count
			}
			row.Missing = out.Observed - reported
			out.Protocols = append(out.Protocols, *row)
		}
		slices.SortFunc(out.Protocols, func(a, b ProtocolCoverageRow) int { return strings.Compare(a.Protocol, b.Protocol) })
		return nil
	})
	if out.ObservedAt.IsZero() {
		out.ObservedAt = time.Now().UTC()
	}
	return out, err
}
