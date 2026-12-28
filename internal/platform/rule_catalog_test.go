package platform

import (
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestSelectRulesPutsHitsFirstAndPages(t *testing.T) {
	entries := []rulegen.Entry{{SID: 1, Message: "SSH scan", ClassType: "recon"}, {SID: 2, Message: "DNS tunnel", ClassType: "policy"}, {SID: 3, Message: "ssh brute", ClassType: "recon"}, {SID: 4, Message: "other"}}
	now := time.Now()
	hits := map[string]store.RuleHit{"3": {Count: 5, Last: now}, "2": {Count: 9, Last: now}, "99": {Count: 1, Last: now}}
	page := selectRules(entries, hits, ruleEntryQuery{page: 1, size: 3})
	if page.Total != 4 || page.Rules != 4 || page.HitRules != 2 || len(page.Items) != 3 || page.Items[0].SID != 2 || page.Items[1].SID != 3 || page.Items[2].SID != 1 || page.Items[2].LastHit != nil {
		t.Fatal("命中规则没有排在前面", page)
	}
	if page.Classes[0] != (ruleClass{"recon", 2}) {
		t.Fatal("类别统计不正确", page.Classes)
	}
	for _, c := range []struct {
		q    ruleEntryQuery
		want []uint32
	}{{ruleEntryQuery{keyword: "ssh", page: 1, size: 10}, []uint32{3, 1}}, {ruleEntryQuery{keyword: "4", page: 1, size: 10}, []uint32{4}}, {ruleEntryQuery{class: "recon", hit: true, page: 1, size: 10}, []uint32{3}}, {ruleEntryQuery{page: 3, size: 3}, nil}} {
		got := selectRules(entries, hits, c.q)
		if len(got.Items) != len(c.want) {
			t.Fatal("筛选数量不正确", c.q, got.Items)
		}
		for i := range c.want {
			if got.Items[i].SID != c.want[i] {
				t.Fatal("筛选结果不正确", c.q, got.Items)
			}
		}
	}
}

func TestRuleCatalogCacheAndQueryAreBounded(t *testing.T) {
	var cache ruleCatalogs
	for i := range cachedRuleCatalogs + 1 {
		cache.put(strconv.Itoa(i), []rulegen.Entry{{SID: uint32(i + 1)}})
	}
	if _, ok := cache.get("0"); ok || len(cache.recent) != cachedRuleCatalogs {
		t.Fatal("规则缓存没有上限")
	}
	for query, want := range map[string]bool{"": true, "keyword=a&page=2&page_size=100&hit=true": true, "page=0": false, "page_size=101": false, "sort=x": false, "page=1&page=2": false} {
		if _, ok := readRuleEntryQuery(httptest.NewRequest("GET", "/?"+query, nil)); ok != want {
			t.Fatal("查询条件校验不正确", query)
		}
	}
}

func TestRuleLookupRejectsInvalidNumbersAndUnavailableStorage(t *testing.T) {
	for target, want := range map[string]int{"0": 400, "x": 400, "4294967296": 400, "7?revision=-1": 400, "7": 503, "7?revision=2": 503} {
		sid, query, _ := strings.Cut(target, "?")
		request := httptest.NewRequest("GET", "/api/v1/rules/"+sid+"?"+query, nil)
		request.SetPathValue("sid", sid)
		response := httptest.NewRecorder()
		(&API{}).ruleBySID(response, request)
		if response.Code != want {
			t.Fatal("规则编号校验不正确", target, response.Code)
		}
	}
}
