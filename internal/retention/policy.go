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

var categories = []Category{
	{"security_logs", "安全日志", "new_indices", "按数据流、保留期和 UTC 周期写入多租户共享索引；索引首次创建时固化保留期，每条记录至少保留所设天数。"},
	{"alerts", "告警数据", "new_indices", "按数据流、保留期和 UTC 周期写入多租户共享索引；索引首次创建时固化保留期，每条记录至少保留所设天数。观察名单命中在登记时按同一天数固化。"},
	{"pcap", "PCAP 数据", "new_samples", "作用于重放样本和连续原包切片；首次归档时固化最长期限。原包存储由全部租户共享，空间不足时最早归档的原包会提前回收。"},
	{"network", "网络事件", "new_indices", "按数据流、保留期和 UTC 周期写入多租户共享索引；索引首次创建时固化保留期，每条记录至少保留所设天数。"},
	{"operations", "操作与任务记录", "new_records", "作用于操作日志与受控任务历史；活动配置不按此期限删除。"},
	{"logins", "登录记录", "new_records", "作用于首次提交的登录验证记录；会话使用独立安全有效期。"},
	{"notifications", "推送记录", "new_records", "作用于推送批次、投递记录和配置历史；运行缓冲另行治理。"},
	{"reports", "安全报告", "new_records", "作用于首次生成的报告作业和统计证据。"},
	{"files", "文件与样本", "pending_pipeline", "保留策略已登记；文件提取与分析存储尚未接入。"},
	{"asset_history", "资产历史", "new_records", "作用于资产、资产组与网段的历史修订；当前登记独立保存。"},
	{"models", "模型分析记录", "new_records", "作用于连接验证、对话作业和模型配置历史；活动配置独立保存。"},
	{"incidents", "安全事件", "new_records", "每份调查修订首次提交时固化期限；未关闭事件及其历史受保护，关闭后仅回收到期记录。"},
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
