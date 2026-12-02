package mcpserver

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/mcpaccess"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type EvidenceBackend interface {
	MCPEvidence(context.Context, mcpaccess.Identity, string, string) (any, error)
	MCPAuthorizeEvidenceDownload(context.Context, mcpaccess.Identity, string) (any, error)
}

var evidenceResourceTemplates = []string{
	"starbeacon://incidents/{id}",
	"starbeacon://packet-analysis/{id}",
}

var evidenceGrantTool = ToolInfo{"evidence.authorize_download", "取证制品下载授权", "evidence:download", "为当前绑定账号拥有的取证 ZIP 生成限时一次性下载授权。"}

type evidenceGrantRequest struct {
	ID string `json:"id" jsonschema:"取证任务编号"`
}

func (s *Server) addEvidence(server *mcp.Server) {
	backend, ok := s.backend.(EvidenceBackend)
	if !ok {
		return
	}
	for n, kind := range []string{"incidents", "packet-analysis"} {
		server.AddResourceTemplate(&mcp.ResourceTemplate{Name: kind, URITemplate: evidenceResourceTemplates[n],
			Title: map[string]string{"incidents": "安全事件证据", "packet-analysis": "报文取证制品"}[kind], MIMEType: "application/json"}, s.readBusinessEvidence)
	}
	s.Info.Tools = append(s.Info.Tools, evidenceGrantTool)
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			result, err := next(ctx, method, req)
			page, ok := result.(*mcp.ListToolsResult)
			if method != "tools/list" || err != nil || !ok {
				return result, err
			}
			if info := requestResourceToken(req); info != nil && slices.Contains(info.Scopes, evidenceGrantTool.Scope) {
				return result, nil
			}
			filtered := *page
			filtered.Tools = []*mcp.Tool{}
			for _, candidate := range page.Tools {
				if candidate.Name != evidenceGrantTool.Name {
					filtered.Tools = append(filtered.Tools, candidate)
				}
			}
			return &filtered, nil
		}
	})
	definition := tool(evidenceGrantTool)
	definition.Annotations.ReadOnlyHint = false
	definition.Annotations.IdempotentHint = false
	mcp.AddTool(server, definition, func(ctx context.Context, req *mcp.CallToolRequest, in evidenceGrantRequest) (*mcp.CallToolResult, Result, error) {
		out, err := s.invoke(ctx, requestToken(req), evidenceGrantTool, func(work context.Context, identity mcpaccess.Identity) (any, bool, error) {
			if !contract.ValidID(in.ID) {
				return nil, false, mcpaccess.ErrDenied
			}
			data, err := backend.MCPAuthorizeEvidenceDownload(work, identity, in.ID)
			return data, false, err
		})
		return nil, out, err
	})
}

func (s *Server) readBusinessEvidence(ctx context.Context, request *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	if request == nil || request.Params == nil {
		return nil, mcp.ResourceNotFoundError("")
	}
	uri := request.Params.URI
	kind, id, ok := strings.Cut(strings.TrimPrefix(uri, "starbeacon://"), "/")
	if !ok || (kind != "incidents" && kind != "packet-analysis") || !contract.ValidID(id) || uri != "starbeacon://"+kind+"/"+id {
		return nil, mcp.ResourceNotFoundError(uri)
	}
	backend := s.backend.(EvidenceBackend)
	result, err := s.invokeAuthorized(ctx, requestResourceToken(request), "resources.read."+kind,
		func(scopes []string) bool { return slices.Contains(scopes, "evidence:read") },
		func(work context.Context, identity mcpaccess.Identity) (any, bool, error) {
			data, err := backend.MCPEvidence(work, identity, kind, id)
			return data, false, err
		})
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: uri, MIMEType: "application/json", Text: string(raw)}}}, nil
}
