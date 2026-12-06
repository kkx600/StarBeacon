package store

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/discovery"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
)

type riskAsset struct {
	inventory.Asset
	id           string
	revision     int64
	begin, end   time.Time
	currentGroup string
}

func (a *riskAsset) ref() string { return "asset/" + a.id + "/" + strconv.FormatInt(a.revision, 10) }
func (a *riskAsset) inScope(g string, q analytics.RiskQuery) bool {
	return (g == "" || a.GroupID == g && a.currentGroup == g) && (q.OrganizationID == "" || q.OrganizationID == a.OrganizationID) &&
		(q.NetworkDomain == "" || q.NetworkDomain == a.NetworkDomain)
}

type riskCatalog struct {
	cutoff    map[string]*riskAsset
	addresses map[string][]*riskAsset
	hosts     map[string][]*riskAsset
	sources   map[string][]coverageSource
}

func loadRiskAssets(ctx context.Context, tx pgx.Tx, tenant string, q analytics.RiskQuery, from time.Time) (riskCatalog, error) {
	return loadRiskAssetHistory(ctx, tx, tenant, q, from, nil)
}

func loadRiskAssetHistory(ctx context.Context, tx pgx.Tx, tenant string, q analytics.RiskQuery, from time.Time, visit func(*riskAsset)) (riskCatalog, error) {
	c := riskCatalog{cutoff: map[string]*riskAsset{}, addresses: map[string][]*riskAsset{}, hosts: map[string][]*riskAsset{}, sources: map[string][]coverageSource{}}
	dbEnd := riskDBCutoff(q.End)
	rows, err := tx.Query(ctx, `WITH versions AS (
	 SELECT id,revision,data,updated_at AS since,$3::timestamptz AS until FROM inventory_objects
	 WHERE tenant_id=$1 AND kind='assets' AND active AND updated_at<$3
	 UNION ALL SELECT h.id,h.revision,h.data,h.valid_from,least(`+inventoryRevisionEnd+`,$3)`+inventoryHistoryNeighbors+`
	 WHERE h.tenant_id=$1 AND h.kind='assets' AND h.active AND h.valid_from<$3 AND `+inventoryRevisionEnd+`>$2 AND h.expires_at>now())
	 SELECT v.id,v.revision,v.data,v.since,v.until,COALESCE((
	  SELECT a.group_id FROM inventory_objects a JOIN inventory_objects g ON g.tenant_id=a.tenant_id AND g.kind='groups'
	  AND g.id=a.group_id AND g.active AND NOT(g.data ? 'rule')
	  WHERE a.tenant_id=$1 AND a.kind='assets' AND a.id=v.id AND a.active),'')
	 FROM versions v ORDER BY v.id,v.since`, tenant, from, dbEnd)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	domains := map[string]bool{}
	for rows.Next() {
		a := new(riskAsset)
		var raw []byte
		if err := rows.Scan(&a.id, &a.revision, &raw, &a.begin, &a.end, &a.currentGroup); err != nil {
			return c, err
		}
		if err := json.Unmarshal(raw, &a.Asset); err != nil {
			return c, err
		}
		if visit != nil {
			visit(a)
		}
		if a.end.Equal(dbEnd) && a.inScope("", q) && (q.Criticality == "" || q.Criticality == a.Criticality) {
			c.cutoff[a.id] = a
		}
		for _, iface := range a.Interfaces {
			for _, ip := range iface.IPs {
				if discovery.EligibleAddress(ip) {
					c.addresses[ip] = append(c.addresses[ip], a)
				}
			}
		}
		if a.EDR != nil && a.EDR.Valid() {
			c.hosts[a.EDR.HostID] = append(c.hosts[a.EDR.HostID], a)
		}
		domains[a.NetworkDomain] = true
	}
	if err := rows.Err(); err != nil {
		return c, err
	}
	names := make([]string, 0, len(domains))
	for d := range domains {
		names = append(names, d)
	}
	if len(names) > 0 {
		err = loadCoverageSources(ctx, tx, tenant, names, analytics.Window{Start: from, End: dbEnd}, c.sources)
	}
	return c, err
}

// 资产版本和地址冲突索引共用一份。每个组只持有截止时与当前授权都在本组的资产。
func (c riskCatalog) groupMembers() map[string]map[string]*riskAsset {
	groups := map[string]map[string]*riskAsset{}
	for id, a := range c.cutoff {
		g := a.currentGroup
		if g == "" || g != a.GroupID {
			continue
		}
		if groups[g] == nil {
			groups[g] = map[string]*riskAsset{}
		}
		groups[g][id] = a
	}
	return groups
}

type riskAssociation struct {
	assets    map[string]*riskAsset
	addresses map[string]bool
	owners    map[string]map[string]bool
	endpoint  bool
}

func (c riskCatalog) associate(doc model.Alert, group string, q analytics.RiskQuery) riskAssociation {
	return c.associateAt(doc, group, q, func(a *riskAsset) *riskAsset { return c.cutoff[a.id] })
}

func (c riskCatalog) associateAt(doc model.Alert, group string, q analytics.RiskQuery, selectAsset func(*riskAsset) *riskAsset) riskAssociation {
	a := riskAssociation{assets: map[string]*riskAsset{}, addresses: map[string]bool{}, owners: map[string]map[string]bool{}}
	unique := func(candidates []*riskAsset, match func(*riskAsset) bool) *riskAsset {
		var found *riskAsset
		for _, v := range candidates {
			if doc.Timestamp.Before(v.begin) || !doc.Timestamp.Before(v.end) || !match(v) {
				continue
			}
			if found != nil && found.id != v.id {
				return nil
			}
			found = v
		}
		if found == nil || !found.inScope(group, q) || selectAsset(found) == nil {
			return nil
		}
		return found
	}
	if ep := doc.DeviceEndpoint; ep != nil {
		v := unique(c.hosts[ep.HostID], func(v *riskAsset) bool {
			b := v.EDR
			return b.SensorID == doc.SensorID && b.RegistrationID == doc.RegistrationID && b.ConnectorID == ep.PluginID && b.DeviceID == ep.DeviceID
		})
		if v != nil {
			a.assets[v.id] = selectAsset(v)
			a.endpoint = true
			for _, iface := range v.Interfaces {
				for _, ip := range []string{doc.Source.IP, doc.Destination.IP} {
					if slices.Contains(iface.IPs, ip) {
						a.addresses[ip] = true
						a.owners[ip] = map[string]bool{v.id: true}
					}
				}
			}
		}
		return a
	}
	if doc.Event.Dataset != "suricata.eve" {
		return a
	}
	// 必须先在登记的探针、代次和时段中唯一确定网络域，再核对该域的地址归属。
	domain := ""
	for d, sources := range c.sources {
		for _, s := range sources {
			if s.Sensor == doc.SensorID && s.Registration == doc.RegistrationID && !doc.Timestamp.Before(s.Since) && doc.Timestamp.Before(s.Until) {
				if domain != "" && domain != d {
					return a
				}
				domain = d
			}
		}
	}
	if domain == "" {
		return a
	}
	for _, ip := range []string{doc.Source.IP, doc.Destination.IP} {
		v := unique(c.addresses[ip], func(v *riskAsset) bool { return v.NetworkDomain == domain })
		if v != nil {
			a.assets[v.id] = selectAsset(v)
			a.addresses[ip] = true
			a.owners[ip] = map[string]bool{v.id: true}
		}
	}
	return a
}
