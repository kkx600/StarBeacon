package mcpserver

import (
	"context"
	"slices"
	"testing"

	"github.com/kkx600/StarBeacon/internal/mcpaccess"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type testEvidenceBackend struct{ *mockBackend }

func (b testEvidenceBackend) MCPEvidence(_ context.Context, identity mcpaccess.Identity, kind, id string) (any, error) {
	if identity.Principal.TenantID != "tenant_owned" || !slices.Contains(identity.GrantedScopes, "evidence:read") {
		return nil, mcpaccess.ErrDenied
	}
	return map[string]string{"kind": kind, "id": id}, nil
}

func (b testEvidenceBackend) MCPAuthorizeEvidenceDownload(_ context.Context, identity mcpaccess.Identity, id string) (any, error) {
	if identity.Principal.TenantID != "tenant_owned" || !slices.Contains(identity.GrantedScopes, "evidence:download") {
		return nil, mcpaccess.ErrDenied
	}
	return map[string]string{"id": id, "session": "owner"}, nil
}

func TestEvidenceScopesApplyToDiscoveryAndUse(t *testing.T) {
	_, backend, endpoint, provider := fixture(t, func(b *mockBackend) Backend { return testEvidenceBackend{b} })
	(*provider)["scope"] = "evidence:read evidence:download"
	backend.identity.Binding.Scopes = []string{"evidence:read"}
	session := resourceSession(t, endpoint)
	ctx := t.Context()
	templates, err := session.ListResourceTemplates(ctx, nil)
	if err != nil || len(templates.ResourceTemplates) != 2 || templates.NextCursor != "" {
		t.Fatal("证据权限没有单独发现业务模板", err, templates)
	}
	const uri = "starbeacon://packet-analysis/packet_job_owned"
	material, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
	if err != nil || resourceData[map[string]string](t, material, uri)["id"] != "packet_job_owned" {
		t.Fatal("业务模板没有读取请求的证据", err)
	}
	listed, err := session.ListTools(ctx, nil)
	if err != nil || slices.ContainsFunc(listed.Tools, func(tool *mcp.Tool) bool { return tool.Name == evidenceGrantTool.Name }) {
		t.Fatal("令牌权限越过服务身份范围", err, listed)
	}
	call := &mcp.CallToolParams{Name: evidenceGrantTool.Name, Arguments: map[string]string{"id": "packet_job_owned"}}
	if result, err := session.CallTool(ctx, call); err == nil && !result.IsError {
		t.Fatal("证据读取权限不能签发下载授权")
	}
	backend.identity.Binding.Scopes = []string{"evidence:download"}
	templates, err = session.ListResourceTemplates(ctx, nil)
	if err != nil || len(templates.ResourceTemplates) != 0 {
		t.Fatal("下载授权权限暴露证据读取资源", err, templates)
	}
	listed, err = session.ListTools(ctx, nil)
	if err != nil || !slices.ContainsFunc(listed.Tools, func(tool *mcp.Tool) bool { return tool.Name == evidenceGrantTool.Name }) {
		t.Fatal("缺少下载授权工具", err, listed)
	}
	if result, err := session.CallTool(ctx, call); err != nil || result.IsError {
		t.Fatal("已匹配权限的下载授权失败", err, result)
	}
}
