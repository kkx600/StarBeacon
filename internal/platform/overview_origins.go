package platform

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/geoip"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/store"
	"golang.org/x/sync/errgroup"
)

const (
	originRows   = 10
	originRegion = 20
)

type originAddress struct {
	addressInfo
	Count int64 `json:"count"`
}

// originRegionCount 是外部地址所在国家或省份的告警数。国内按省份，其余按国家。
type originRegionCount struct {
	Code     string `json:"code,omitempty"`
	Country  string `json:"country,omitempty"`
	Province string `json:"province,omitempty"`
	Count    int64  `json:"count"`
}

type alertOrigins struct {
	Window   analytics.Window    `json:"window"`
	Total    int64               `json:"total"`
	Complete bool                `json:"complete"`
	Sources  []originAddress     `json:"sources"`
	Targets  []originAddress     `json:"targets"`
	Regions  []originRegionCount `json:"regions"`
}

// summarizeOrigins 归并外部地址的地区。一条告警的两端都是公网地址时，分别计入各自地区。
func summarizeOrigins(input store.AlertEndpoints, database *geoip.Database) alertOrigins {
	out := alertOrigins{Total: input.Total, Complete: input.Complete, Regions: []originRegionCount{}}
	regions := map[originRegionCount]int64{}
	describe := func(rows []store.AddressCount) []originAddress {
		top := []originAddress{}
		for _, row := range rows {
			addr, err := netip.ParseAddr(row.Address)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			item := originAddress{addressInfo{Address: addr.String(), Public: geoip.Public(addr)}, row.Count}
			if location, ok := database.Lookup(addr); ok {
				item.Location = &location
				region := originRegionCount{Code: location.Code, Country: location.Country}
				if location.Code == "CN" {
					region.Province = location.Province
				}
				regions[region] += row.Count
			}
			if len(top) < originRows {
				top = append(top, item)
			}
		}
		return top
	}
	out.Sources, out.Targets = describe(input.Sources), describe(input.Targets)
	for region, count := range regions {
		region.Count = count
		out.Regions = append(out.Regions, region)
	}
	slices.SortFunc(out.Regions, func(a, b originRegionCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Code, b.Code), cmp.Compare(a.Province, b.Province))
	})
	out.Regions = out.Regions[:min(len(out.Regions), originRegion)]
	return out
}

// attackEndpoint 是地图上的一端。没有位置的一端由页面放在本网络所在处。
type attackEndpoint struct {
	addressInfo
	Position *geoip.Point `json:"position,omitempty"`
}

type attackEvent struct {
	EventID   string         `json:"event_id"`
	RawSHA256 string         `json:"raw_sha256"`
	At        time.Time      `json:"at"`
	Severity  string         `json:"severity"`
	Rule      string         `json:"rule"`
	Source    attackEndpoint `json:"source"`
	Target    attackEndpoint `json:"target"`
}

type attackOrigin struct {
	originRegionCount
	Position geoip.Point `json:"position"`
}

type attackView struct {
	Window     analytics.Window `json:"window"`
	ObservedAt time.Time        `json:"observed_at"`
	Origins    []attackOrigin   `json:"origins"`
	Events     []attackEvent    `json:"events"`
	Inbound    int64            `json:"inbound"`
	Outbound   int64            `json:"outbound"`
	Located    bool             `json:"located"`
}

const attackEvents = 100

func placeEndpoint(address string, database *geoip.Database) attackEndpoint {
	out := attackEndpoint{addressInfo: addressInfo{Address: address}}
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return out
	}
	addr = addr.Unmap()
	out.Address, out.Public = addr.String(), geoip.Public(addr)
	if location, ok := database.Lookup(addr); ok {
		out.Location = &location
		if point, ok := location.Position(); ok {
			out.Position = &point
		}
	}
	return out
}

// attackMap 汇总外部地址的地区分布，并列出最近的外部告警。位置只到国家或省级。
func attackMap(endpoints store.AlertEndpoints, alerts store.ExternalAlerts, database *geoip.Database) attackView {
	out := attackView{Origins: []attackOrigin{}, Events: []attackEvent{}, Inbound: alerts.Inbound, Outbound: alerts.Outbound, Located: database != nil}
	regions := map[originRegionCount]int64{}
	for _, row := range slices.Concat(endpoints.Sources, endpoints.Targets) {
		if point := placeEndpoint(row.Address, database); point.Position != nil {
			region := originRegionCount{Code: point.Location.Code, Country: point.Location.Country}
			if region.Code == "CN" {
				region.Province = point.Location.Province
			}
			regions[region] += row.Count
		}
	}
	for region, count := range regions {
		position, _ := geoip.Location{Code: region.Code, Province: region.Province}.Position()
		region.Count = count
		out.Origins = append(out.Origins, attackOrigin{region, position})
	}
	slices.SortFunc(out.Origins, func(a, b attackOrigin) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Code, b.Code), cmp.Compare(a.Province, b.Province))
	})
	for _, alert := range alerts.Items {
		out.Events = append(out.Events, attackEvent{EventID: alert.EventID, RawSHA256: alert.RawSHA256, At: alert.Timestamp, Severity: alert.Severity, Rule: alert.Rule.Name,
			Source: placeEndpoint(alert.Source.IP, database), Target: placeEndpoint(alert.Destination.IP, database)})
	}
	return out
}

func (a *API) overviewAttacks(w http.ResponseWriter, r *http.Request) {
	var window analytics.Window
	if httpapi.Decode(w, r, &window) != nil || window.Validate() != nil {
		httpapi.Fail(w, r, 400, "invalid_window", "请选择不超过 31 天的有效统计时间范围")
		return
	}
	if a.DB == nil || a.ES == nil {
		httpapi.Fail(w, r, 503, "overview_unavailable", "攻击态势服务异常，请稍后重试")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	user := httpapi.Principal(r)
	group := user.AssetScope()
	var scope []store.AssetObservationScope
	var err error
	if group != "" {
		scope, err = a.DB.AssetObservationScope(ctx, user.TenantID, group)
	}
	var endpoints store.AlertEndpoints
	var alerts store.ExternalAlerts
	if err == nil {
		var work errgroup.Group
		work.Go(func() (err error) {
			endpoints, err = a.ES.AlertEndpoints(ctx, user.TenantID, window, scope, group != "")
			return err
		})
		work.Go(func() (err error) {
			alerts, err = a.ES.ExternalAlerts(ctx, user.TenantID, window, scope, group != "", attackEvents)
			return err
		})
		err = work.Wait()
	}
	if err != nil {
		httpapi.Fail(w, r, 503, "overview_unavailable", "攻击态势没有完整返回，请稍后重试")
		return
	}
	out := attackMap(endpoints, alerts, a.GeoIP)
	out.Window, out.ObservedAt = window, time.Now().UTC()
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, 200, out)
}

func (a *API) overviewOrigins(w http.ResponseWriter, r *http.Request) {
	var window analytics.Window
	if httpapi.Decode(w, r, &window) != nil || window.Validate() != nil {
		httpapi.Fail(w, r, 400, "invalid_window", "请选择不超过 31 天的有效统计时间范围")
		return
	}
	if a.DB == nil || a.ES == nil {
		httpapi.Fail(w, r, 503, "overview_unavailable", "来源统计服务异常，请稍后重试")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	user := httpapi.Principal(r)
	group := user.AssetScope()
	var scope []store.AssetObservationScope
	var err error
	if group != "" {
		scope, err = a.DB.AssetObservationScope(ctx, user.TenantID, group)
	}
	var endpoints store.AlertEndpoints
	if err == nil {
		endpoints, err = a.ES.AlertEndpoints(ctx, user.TenantID, window, scope, group != "")
	}
	if err != nil {
		httpapi.Fail(w, r, 503, "overview_unavailable", "来源统计未能完整返回，请稍后重试")
		return
	}
	out := summarizeOrigins(endpoints, a.GeoIP)
	out.Window = window
	var addresses []string
	for _, item := range slices.Concat(out.Sources, out.Targets) {
		addresses = append(addresses, item.Address)
	}
	owners, err := a.DB.AddressOwners(ctx, user.TenantID, group, addresses)
	if err != nil {
		httpapi.Fail(w, r, 503, "storage_unavailable", "暂时无法读取资产登记")
		return
	}
	for _, rows := range [][]originAddress{out.Sources, out.Targets} {
		for i := range rows {
			if owner, ok := owners[rows[i].Address]; ok {
				rows[i].Owner = &owner
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, 200, out)
}
