//go:build integration && linux

package main

import (
	"testing"

	"github.com/kkx600/StarBeacon/internal/plugingen"
	"github.com/kkx600/StarBeacon/internal/response"
)

// 在远程隔离执行器里核对生成脚本的真实只读调用。
func TestHealthScriptMustReadFrozenRoute(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`return http.get("/api/status").status == 200`, true},
		{`return http.get("/health").status == 200`, false},
		{`return True`, false},
	} {
		c := &plugingen.Candidate{Script: &response.PluginScript{Source: "def health(ctx):\n    " + tc.body + "\n", Entries: []string{"health"}}, Examples: []response.PluginExample{{Method: "GET", Path: "/api/status", Status: 200}}}
		got := gradeHealth(c, "/api/status")
		if got.NeedsReview || got.Matched != tc.want {
			t.Fatalf("脚本 %q 的实际请求结果错误 %+v", tc.body, got)
		}
	}
}
