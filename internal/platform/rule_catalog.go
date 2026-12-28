package platform

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/store"
)

const (
	ruleHitWindow      = 7 * 24 * time.Hour
	cachedRuleCatalogs = 3
)

// ruleCatalogs 按正文摘要缓存解析结果。五万条规则的正文约 40 MiB，每次翻页都重新读取和解析会很慢。
type ruleCatalogs struct {
	mu     sync.Mutex
	recent []ruleCatalog
}

type ruleCatalog struct {
	digest  string
	entries []rulegen.Entry
}

func (c *ruleCatalogs) get(digest string) ([]rulegen.Entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := slices.IndexFunc(c.recent, func(v ruleCatalog) bool { return v.digest == digest })
	if at < 0 {
		return nil, false
	}
	found := c.recent[at]
	c.recent = append(slices.Delete(c.recent, at, at+1), found)
	return found.entries, true
}

func (c *ruleCatalogs) put(digest string, entries []rulegen.Entry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recent = append(slices.DeleteFunc(c.recent, func(v ruleCatalog) bool { return v.digest == digest }), ruleCatalog{digest, entries})
	if len(c.recent) > cachedRuleCatalogs {
		c.recent = slices.Delete(c.recent, 0, 1)
	}
}

func (a *API) packageRules(ctx context.Context, tenant, id string, revision int64) ([]rulegen.Entry, error) {
	digest, err := a.DB.RulePackageDigest(ctx, tenant, id, revision)
	if err != nil {
		return nil, err
	}
	if entries, ok := a.ruleCatalogs.get(digest); ok {
		return entries, nil
	}
	value, err, _ := a.overviewFlight.Do("rules/"+digest, func() (any, error) {
		text, err := a.DB.RulePackageText(ctx, tenant, id, revision)
		if err != nil {
			return nil, err
		}
		entries, err := rulegen.Catalog(text)
		if err == nil {
			a.ruleCatalogs.put(digest, entries)
		}
		return entries, err
	})
	if err != nil {
		return nil, err
	}
	return value.([]rulegen.Entry), nil
}

type ruleEntryView struct {
	rulegen.Entry
	Hits    int64      `json:"hits"`
	LastHit *time.Time `json:"last_hit_at,omitempty"`
}

type ruleEntryPage struct {
	Items    []ruleEntryView `json:"items"`
	Total    int             `json:"total"`
	Rules    int             `json:"rules"`
	HitRules int             `json:"hit_rules"`
	Page     int             `json:"page"`
	PageSize int             `json:"page_size"`
	Classes  []ruleClass     `json:"classes"`
	HitsDays int             `json:"hits_days"`
}

type ruleClass struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type ruleEntryQuery struct {
	keyword, class string
	hit            bool
	page, size     int
}

func readRuleEntryQuery(r *http.Request) (ruleEntryQuery, bool) {
	values := r.URL.Query()
	for key, value := range values {
		if len(value) != 1 || !slices.Contains([]string{"keyword", "classtype", "hit", "page", "page_size"}, key) {
			return ruleEntryQuery{}, false
		}
	}
	number := func(key string, fallback int) int {
		if values.Get(key) == "" {
			return fallback
		}
		n, _ := strconv.Atoi(values.Get(key))
		return n
	}
	q := ruleEntryQuery{strings.ToLower(strings.TrimSpace(values.Get("keyword"))), values.Get("classtype"), values.Get("hit") == "true", number("page", 1), number("page_size", 20)}
	return q, q.page > 0 && q.page <= 1_000_000 && q.size > 0 && q.size <= 100 && len(q.keyword) <= 256 && len(q.class) <= 128
}

// selectRules 筛选并分页。命中过的规则按命中数从高到低排在前面，其余保持正文顺序。
func selectRules(entries []rulegen.Entry, hits map[string]store.RuleHit, q ruleEntryQuery) ruleEntryPage {
	out := ruleEntryPage{Items: []ruleEntryView{}, Rules: len(entries), Page: q.page, PageSize: q.size, Classes: []ruleClass{}, HitsDays: int(ruleHitWindow / (24 * time.Hour))}
	classes := map[string]int{}
	var hot, cold []ruleEntryView
	for _, entry := range entries {
		if entry.ClassType != "" {
			classes[entry.ClassType]++
		}
		sid := strconv.FormatUint(uint64(entry.SID), 10)
		hit, seen := hits[sid]
		if seen {
			out.HitRules++
		}
		if q.class != "" && entry.ClassType != q.class || q.hit && !seen || q.keyword != "" && sid != q.keyword && !strings.Contains(strings.ToLower(entry.Message), q.keyword) {
			continue
		}
		if seen {
			hot = append(hot, ruleEntryView{entry, hit.Count, &hit.Last})
		} else {
			cold = append(cold, ruleEntryView{Entry: entry})
		}
	}
	slices.SortStableFunc(hot, func(a, b ruleEntryView) int { return cmp.Compare(b.Hits, a.Hits) })
	matched := append(hot, cold...)
	out.Total = len(matched)
	if start := (q.page - 1) * q.size; start < len(matched) {
		out.Items = append(out.Items, matched[start:min(start+q.size, len(matched))]...)
	}
	for name, count := range classes {
		out.Classes = append(out.Classes, ruleClass{name, count})
	}
	slices.SortFunc(out.Classes, func(a, b ruleClass) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name))
	})
	return out
}

func (a *API) ruleEntries(w http.ResponseWriter, r *http.Request) {
	revision, err := strconv.ParseInt(r.PathValue("revision"), 10, 64)
	query, ok := readRuleEntryQuery(r)
	if err != nil || revision < 1 || !contract.ValidID(r.PathValue("id")) || !ok {
		httpapi.Fail(w, r, 400, "invalid_rule_query", "规则查询条件无效")
		return
	}
	if a.DB == nil || a.ES == nil {
		httpapi.Fail(w, r, 503, "search_unavailable", "规则查询服务异常，请稍后重试")
		return
	}
	// 首次解析大规则包需要数秒，不受浏览器取消影响，后续请求直接复用。
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	tenant := httpapi.Principal(r).TenantID
	target, err := a.DB.RulePackage(ctx, tenant, r.PathValue("id"), revision)
	if err != nil {
		operationError(w, r, err)
		return
	}
	if target.Builtin {
		builtinRulesHidden(w, r)
		return
	}
	entries, err := a.packageRules(ctx, tenant, r.PathValue("id"), revision)
	if err != nil {
		operationError(w, r, err)
		return
	}
	hits, err := a.ES.RuleHits(ctx, tenant, time.Now().Add(-ruleHitWindow))
	if err != nil {
		httpapi.Fail(w, r, 503, "search_unavailable", "规则命中统计未完成，请稍后重试")
		return
	}
	httpapi.JSON(w, 200, selectRules(entries, hits, query))
}

type matchedRule struct {
	Rule            rulegen.Entry `json:"rule"`
	PackageID       string        `json:"package_id"`
	PackageName     string        `json:"package_name"`
	PackageRevision int64         `json:"package_revision"`
	// Builtin 表示平台内置规则，对外只提供编号和名称。
	Builtin bool `json:"builtin,omitempty"`
}

// public 去掉内置规则的原文，返回给页面、助手或其他外部使用方之前必须调用。
func (m matchedRule) public() matchedRule {
	if m.Builtin {
		m.Rule.Text = ""
	}
	return m
}

// ruleBySID 按编号返回规则原文，供告警说明命中依据。同一编号存在于多个规则包时优先返回修订一致的一条。
func (a *API) ruleBySID(w http.ResponseWriter, r *http.Request) {
	sid, err := strconv.ParseUint(r.PathValue("sid"), 10, 32)
	var revision uint64
	if value := r.URL.Query().Get("revision"); value != "" && err == nil {
		revision, err = strconv.ParseUint(value, 10, 32)
	}
	if err != nil || sid == 0 {
		httpapi.Fail(w, r, 400, "invalid_rule_query", "规则编号或修订无效")
		return
	}
	if a.DB == nil {
		httpapi.Fail(w, r, 503, "search_unavailable", "规则查询服务异常，请稍后重试")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	found, err := a.findRule(ctx, httpapi.Principal(r).TenantID, sid, revision)
	if err != nil {
		operationError(w, r, err)
		return
	}
	if found == nil {
		httpapi.Fail(w, r, 404, "rule_not_found", "现有规则包中没有这条规则")
		return
	}
	httpapi.JSON(w, 200, found.public())
}

// findRule 在现有规则包中查找规则，没有时返回空。结果可能包含内置规则原文，对外提供前先取 public。
func (a *API) findRule(ctx context.Context, tenant string, sid, revision uint64) (*matchedRule, error) {
	packages, err := a.DB.RulePackages(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var found *matchedRule
	for _, p := range packages {
		entries, err := a.packageRules(ctx, tenant, p.ID, p.Revision)
		if err != nil {
			return nil, err
		}
		at := slices.IndexFunc(entries, func(v rulegen.Entry) bool { return uint64(v.SID) == sid })
		if at < 0 {
			continue
		}
		if exact := uint64(entries[at].Revision) == revision; exact || found == nil {
			found = &matchedRule{entries[at], p.ID, p.Name, p.Revision, p.Builtin}
			if exact {
				break
			}
		}
	}
	return found, nil
}
