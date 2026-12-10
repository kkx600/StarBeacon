package analytics

import "time"

const GroupAssetDefinition = "delegated-registered-assets.v1"

// 集团只能核对各授权租户的登记数量。数量使用十进制字符串与总览的其他计数一致。
type GroupAssetContribution struct {
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
	Assets   int64  `json:"assets,string"`
}

type GroupAssets struct {
	Definition string                   `json:"definition"`
	ObservedAt time.Time                `json:"observed_at"`
	Total      int64                    `json:"total,string"`
	Items      []GroupAssetContribution `json:"items"`
}
