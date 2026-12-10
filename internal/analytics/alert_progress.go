package analytics

import "time"

// 来源进度记录来源自己的事件时间和平台的交付时间。两种时间不能互相代替。
type SourceProgress struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	LastDelivery     *time.Time `json:"last_delivery,omitempty"`
	DeclaredThrough  *time.Time `json:"declared_through,omitempty"`
	ConfirmedThrough *time.Time `json:"confirmed_through,omitempty"`
}

type AlertProgress struct {
	State     string           `json:"state"`
	Expected  int              `json:"expected"`
	Confirmed int              `json:"confirmed"`
	Pending   []SourceProgress `json:"pending,omitempty"`
}

func (v *AlertProgress) Complete() bool { return v != nil && v.State == "complete" }

func (v *AlertProgress) Valid() bool {
	if v == nil {
		return true
	} // 升级前生成的统计只保留已观测数。
	if v.Expected < 0 || v.Confirmed < 0 || v.Confirmed > v.Expected || len(v.Pending) > v.Expected {
		return false
	}
	switch v.State {
	case "complete":
		return v.Expected > 0 && v.Expected == v.Confirmed && len(v.Pending) == 0
	case "pending":
		return v.Expected > v.Confirmed
	case "unlisted", "unmonitored":
		return v.Expected > 0
	case "unknown":
		return v.Expected == 0 && v.Confirmed == 0
	}
	return false
}

// 报告普通正文保存完整性状态。来源名称与最后交付位置按生成时的观测授权另存。
type ReportSourceProgress struct {
	Window  Window           `json:"window"`
	Pending []SourceProgress `json:"pending"`
}
