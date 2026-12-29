// Package retention 定义分类保留期与策略发布边界，不以缓存 TTL 代替业务留存。
package retention

import (
	"fmt"
	"time"
)

const DefaultDays = 180

type Category struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Scope    string `json:"scope"`
	Boundary string `json:"boundary"`
}

// Boundary 说明类别包含的内容，以及不受保留期影响的部分，直接显示在页面上。
var categories = []Category{
	{"security_logs", "安全日志", "new_indices", "接入的 Syslog 日志。"},
	{"alerts", "告警数据", "new_indices", "检测引擎产生的告警，以及观察名单的命中记录。"},
	{"pcap", "PCAP 数据", "new_samples", "连续记录的原始数据包和导入的重放样本。存储空间不足时，最早的原包会提前删除。"},
	{"network", "网络事件", "new_indices", "会话、HTTP、DNS、TLS 等协议记录。"},
	{"operations", "操作与任务记录", "new_records", "操作日志和下发给探针的任务记录。正在使用的配置不会删除。"},
	{"logins", "登录记录", "new_records", "登录成功和失败的记录。不影响已登录会话的有效期。"},
	{"notifications", "推送记录", "new_records", "通知的推送记录和渠道的历史配置。"},
	{"reports", "安全报告", "new_records", "已生成的报告及其统计数据。"},
	{"files", "文件与样本", "pending_pipeline", "从流量中提取的文件。当前版本不提取文件，设置后暂不生效。"},
	{"asset_history", "资产历史", "new_records", "资产、资产组和网段的修改历史。当前登记的资产不会删除。"},
	{"models", "模型分析记录", "new_records", "智能对话、告警研判和模型测试的记录。模型配置不会删除。"},
	{"incidents", "安全事件", "new_records", "已关闭事件的调查记录。未关闭的事件不会删除。"},
}

func Catalog() []Category { return append([]Category(nil), categories...) }
func Lookup(id string) (Category, bool) {
	for _, category := range categories {
		if category.ID == id {
			return category, true
		}
	}
	return Category{}, false
}

type Policy struct {
	Category  string    `json:"category"`
	Days      int       `json:"days"`
	Revision  int64     `json:"revision"`
	UpdatedAt time.Time `json:"updated_at"`
	// Recompute 是最近一次同时调整已有数据的执行情况，没有执行过时为空。
	Recompute *Recompute `json:"recompute,omitempty"`
}

// Recompute 记录已有数据的期限调整。Records 是改变了到期时间的业务记录，Events 是按新期限删除的事件。
type Recompute struct {
	Category   string     `json:"-"`
	Revision   int64      `json:"-"`
	CheckedAt  *time.Time `json:"-"`
	Days       int        `json:"days"`
	State      string     `json:"state"`
	AppliedAt  time.Time  `json:"applied_at"`
	Records    int64      `json:"records"`
	Events     int64      `json:"events"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// ApplyExisting 表示发布时同时调整已有数据，ApplyFuture 只影响之后写入的数据。
const (
	ApplyFuture   = "future"
	ApplyExisting = "existing"
)

type Candidate struct {
	Category         string `json:"category"`
	Days             int    `json:"days"`
	ExpectedRevision int64  `json:"expected_revision"`
	ApplyMode        string `json:"apply_mode"`
}

func (c Candidate) Validate() error {
	if _, ok := Lookup(c.Category); !ok {
		return fmt.Errorf("留存类别无效")
	}
	if c.Days < 1 || c.Days > 3650 || c.ExpectedRevision < 1 {
		return fmt.Errorf("保留期必须为 1–3650 天，并提供当前策略修订")
	}
	if c.ApplyMode != ApplyFuture && c.ApplyMode != ApplyExisting {
		return fmt.Errorf("请选择只影响新数据，或同时调整已有数据")
	}
	return nil
}

type Preview struct {
	ID                 string    `json:"id"`
	Candidate          Candidate `json:"candidate"`
	CurrentDays        int       `json:"current_days"`
	Scope              string    `json:"scope"`
	Boundary           string    `json:"boundary"`
	ExistingUnmodified bool      `json:"existing_unmodified"`
	Impact             *Impact   `json:"impact,omitempty"`
	ExpiresAt          time.Time `json:"expires_at"`
}

// Impact 是调整已有数据的影响。Records 是到期时间会改变的业务记录，ExpiringRecords 与 ExpiringEvents 发布后随即到期并被删除。
type Impact struct {
	Records         int64 `json:"records"`
	ExpiringRecords int64 `json:"expiring_records"`
	ExpiringEvents  int64 `json:"expiring_events"`
}
type Change struct {
	PreviewID string    `json:"preview_id"`
	Candidate Candidate `json:"candidate"`
}
