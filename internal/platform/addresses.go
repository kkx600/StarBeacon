package platform

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	"github.com/kkx600/StarBeacon/internal/geoip"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/store"
)

const maxResolvedAddresses = 200

// addressInfo 说明一个地址是谁。公网地址给出归属地，内网地址给出登记的资产或网段。
type addressInfo struct {
	Address  string              `json:"address"`
	Public   bool                `json:"public"`
	Location *geoip.Location     `json:"location,omitempty"`
	Owner    *store.AddressOwner `json:"owner,omitempty"`
}

func (a *API) resolveAddresses(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Addresses []string `json:"addresses"`
	}
	if err := httpapi.Decode(w, r, &input); err != nil || len(input.Addresses) == 0 || len(input.Addresses) > maxResolvedAddresses {
		httpapi.Fail(w, r, 400, "invalid_addresses", "每次查询 1 至 200 个 IP 地址")
		return
	}
	items := make([]addressInfo, 0, len(input.Addresses))
	names := make([]string, 0, len(input.Addresses))
	seen := map[netip.Addr]bool{}
	for _, value := range input.Addresses {
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			httpapi.Fail(w, r, 400, "invalid_addresses", "IP 地址格式无效")
			return
		}
		if addr = addr.Unmap(); seen[addr] {
			continue
		}
		seen[addr] = true
		item := addressInfo{Address: addr.String(), Public: geoip.Public(addr)}
		if location, ok := a.GeoIP.Lookup(addr); ok {
			item.Location = &location
		}
		items, names = append(items, item), append(names, item.Address)
	}
	if a.DB != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		user := httpapi.Principal(r)
		owners, err := a.DB.AddressOwners(ctx, user.TenantID, user.AssetScope(), names)
		if err != nil {
			httpapi.Fail(w, r, 503, "storage_unavailable", "暂时无法读取资产登记")
			return
		}
		for i := range items {
			if owner, ok := owners[items[i].Address]; ok {
				items[i].Owner = &owner
			}
		}
	}
	httpapi.JSON(w, 200, map[string]any{"items": items, "database": a.GeoIP != nil})
}
