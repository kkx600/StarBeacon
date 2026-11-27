package response

import (
	"errors"
	"slices"

	"github.com/kkx600/StarBeacon/internal/contract"
)

var ErrHostBinding = errors.New("EDR 终端绑定缺失、冲突或已变更")

const (
	IsolateKind       = "response.isolate"
	IsolationReadKind = "response.isolation.read"
	ReleaseKind       = "response.release"
)

func ValidKind(kind string) bool {
	return kind == "response.block" || kind == "response.read" || kind == "response.revoke" || IsolationKind(kind)
}

func IsolationKind(kind string) bool {
	return kind == IsolateKind || kind == IsolationReadKind || kind == ReleaseKind
}

func CreatesLease(kind string) bool { return kind == "response.block" || kind == IsolateKind }

func ReleasesLease(kind string) bool { return kind == "response.revoke" || kind == ReleaseKind }

type AssetRef struct {
	AssetID       string `json:"asset_id"`
	AssetRevision int64  `json:"asset_revision"`
}

func (v AssetRef) Valid() bool {
	return contract.ValidID(v.AssetID) && v.AssetRevision > 0 && v.AssetRevision <= 9007199254740991
}

// HostTarget 冻结资产修订、受保护范围核对所用的地址和设备端稳定终端标识。
type HostTarget struct {
	AssetRef
	HostID    string   `json:"host_id"`
	Addresses []string `json:"addresses"`
}

func (v HostTarget) Valid() bool {
	return v.AssetRef.Valid() && contract.ValidID(v.HostID) && ValidHostAddresses(v.Addresses)
}

func ValidHostAddresses(addresses []string) bool {
	if len(addresses) < 1 || len(addresses) > 32 {
		return false
	}
	for i, address := range addresses {
		if !ValidTarget(address) || i != 0 && addresses[i-1] >= address {
			return false
		}
	}
	return true
}

// HostPolicy 由采集器私有配置约束可操作的终端，保护条目优先。
type HostPolicy struct {
	AllowedHosts   []string `json:"allowed_hosts"`
	ProtectedHosts []string `json:"protected_hosts"`
}

func (p HostPolicy) Valid() bool {
	if len(p.AllowedHosts) < 1 || len(p.AllowedHosts) > 256 || len(p.ProtectedHosts) > 256 {
		return false
	}
	for _, list := range [][]string{p.AllowedHosts, p.ProtectedHosts} {
		seen := make(map[string]bool, len(list))
		for _, id := range list {
			if !contract.ValidID(id) || seen[id] {
				return false
			}
			seen[id] = true
		}
	}
	return true
}

func (p HostPolicy) Allows(id string) bool {
	return slices.Contains(p.AllowedHosts, id) && !slices.Contains(p.ProtectedHosts, id)
}
