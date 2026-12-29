package mcpserver

import (
	"context"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/llm"
	"github.com/kkx600/StarBeacon/internal/mcpaccess"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// taskTimeout 覆盖报告统计的准备时间，模型调用在后台执行。
const taskTimeout = 25 * time.Second

// TaskBackend 提交调用模型的任务。模型和每天的次数由服务身份的配置决定，调用方不能选择。
type TaskBackend interface {
	MCPSubmitTask(context.Context, mcpaccess.Identity, TaskRequest) (Task, error)
	MCPTask(context.Context, mcpaccess.Identity, string) (Task, error)
	MCPCancelTask(context.Context, mcpaccess.Identity, string) (Task, error)
}

type TriageTask struct {
	Key       string `json:"idempotency_key" jsonschema:"8–64 个字符的请求键，重试时使用同一个，避免重复计费"`
	EventID   string `json:"event_id" jsonschema:"告警编号，来自 alerts.search"`
	RawSHA256 string `json:"raw_sha256" jsonschema:"告警原文摘要，来自 alerts.search"`
	Note      string `json:"note,omitempty" jsonschema:"补充说明，最多 2000 个字符"`
}
type RuleTask struct {
	Key         string `json:"idempotency_key" jsonschema:"8–64 个字符的请求键，重试时使用同一个，避免重复计费"`
	Description string `json:"description" jsonschema:"需要检测的行为，最多 4000 个字符"`
	Candidates  int    `json:"candidates,omitempty" jsonschema:"候选规则数，1–3，默认 1"`
}
type ReportTask struct {
	Key      string `json:"idempotency_key" jsonschema:"8–64 个字符的请求键，重试时使用同一个，避免重复计费"`
	Period   string `json:"period" jsonschema:"daily、weekly 或 monthly，周期必须已经结束"`
	Date     string `json:"date" jsonschema:"周期内的任意一天，格式 2006-01-02"`
	Timezone string `json:"timezone,omitempty" jsonschema:"IANA 时区，默认 Asia/Shanghai"`
}
type TaskInput struct {
	ID string `json:"id" jsonschema:"提交任务时返回的编号"`
}

// TaskRequest 三项中只填写与 Kind 对应的一项。
type TaskRequest struct {
	Kind, Key string
	Triage    *TriageTask
	Rule      *RuleTask
	Report    *ReportTask
}

// Task 是任务状态。Result 在完成后给出，均为模型建议，没有经过人工核实。
type Task struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	State      string     `json:"state"`
	Code       string     `json:"code,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Usage      *llm.Usage `json:"usage,omitempty"`
	Cost       *llm.Cost  `json:"cost,omitempty"`
	Result     any        `json:"result,omitempty"`
}

var taskTools = []ToolInfo{
	{"triage.create", "提交告警研判", mcpaccess.TaskScope, "用平台配置的模型研判一条告警，会产生模型费用。研判只作参考，不会触发自动处置。"},
	{"rules.generate", "生成检测规则", mcpaccess.TaskScope, "用平台配置的模型按描述生成候选规则，会产生模型费用。候选不会自动保存或发布。"},
	{"reports.create", "生成安全报告", mcpaccess.TaskScope, "生成日报、周报或月报草稿，会产生模型费用。报告须在平台复核后发布。"},
	{"tasks.get", "查看任务", mcpaccess.TaskScope, "查看由当前服务身份提交的任务状态、用量和结果。"},
	{"tasks.cancel", "取消任务", mcpaccess.TaskScope, "取消由当前服务身份提交、还没有完成的任务。已经发出的模型请求可能仍会计费。"},
}

func isTaskTool(name string) bool {
	return slices.ContainsFunc(taskTools, func(t ToolInfo) bool { return t.Name == name })
}

func (s *Server) addTasks(server *mcp.Server) {
	backend, ok := s.backend.(TaskBackend)
	if !ok {
		return
	}
	s.Info.Tools = append(s.Info.Tools, taskTools...)
	s.restricted = append(s.restricted, taskTools...)
	submit := func(ctx context.Context, req *mcp.CallToolRequest, tool ToolInfo, input TaskRequest) (*mcp.CallToolResult, Result, error) {
		result, err := s.invoke(ctx, requestToken(req), tool, func(ctx context.Context, i mcpaccess.Identity) (any, bool, error) {
			if !contract.ValidID(input.Key) || len(input.Key) < 8 {
				return nil, false, mcpaccess.Problem("idempotency_key 须为 8–64 个小写字母、数字、下划线或连字符")
			}
			task, err := backend.MCPSubmitTask(ctx, i, input)
			return task, false, err
		})
		return nil, result, err
	}
	mcp.AddTool(server, taskTool(taskTools[0]), func(ctx context.Context, req *mcp.CallToolRequest, in TriageTask) (*mcp.CallToolResult, Result, error) {
		return submit(ctx, req, taskTools[0], TaskRequest{Kind: "triage", Key: in.Key, Triage: &in})
	})
	mcp.AddTool(server, taskTool(taskTools[1]), func(ctx context.Context, req *mcp.CallToolRequest, in RuleTask) (*mcp.CallToolResult, Result, error) {
		return submit(ctx, req, taskTools[1], TaskRequest{Kind: "rule", Key: in.Key, Rule: &in})
	})
	mcp.AddTool(server, taskTool(taskTools[2]), func(ctx context.Context, req *mcp.CallToolRequest, in ReportTask) (*mcp.CallToolResult, Result, error) {
		return submit(ctx, req, taskTools[2], TaskRequest{Kind: "report", Key: in.Key, Report: &in})
	})
	for n, act := range []func(context.Context, mcpaccess.Identity, string) (Task, error){backend.MCPTask, backend.MCPCancelTask} {
		info := taskTools[3+n]
		definition := taskTool(info)
		definition.Annotations.ReadOnlyHint = n == 0
		mcp.AddTool(server, definition, func(ctx context.Context, req *mcp.CallToolRequest, in TaskInput) (*mcp.CallToolResult, Result, error) {
			result, err := s.invoke(ctx, requestToken(req), info, func(ctx context.Context, i mcpaccess.Identity) (any, bool, error) {
				if !contract.ValidID(in.ID) {
					return nil, false, mcpaccess.Problem("任务编号无效")
				}
				task, err := act(ctx, i, in.ID)
				return task, false, err
			})
			return nil, result, err
		})
	}
}

// taskTool 声明会产生费用并访问外部模型，相同请求键重复提交没有额外效果。
func taskTool(info ToolInfo) *mcp.Tool {
	yes := true
	definition := tool(info)
	definition.Annotations.ReadOnlyHint = false
	definition.Annotations.OpenWorldHint = &yes
	return definition
}

// hideRestricted 从工具目录中去掉当前令牌没有授权的取证和任务工具。
func (s *Server) hideRestricted(server *mcp.Server) {
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			result, err := next(ctx, method, req)
			page, ok := result.(*mcp.ListToolsResult)
			if method != "tools/list" || err != nil || !ok {
				return result, err
			}
			var scopes []string
			if info := requestResourceToken(req); info != nil {
				scopes = info.Scopes
			}
			filtered := *page
			filtered.Tools = []*mcp.Tool{}
			for _, candidate := range page.Tools {
				if !slices.ContainsFunc(s.restricted, func(t ToolInfo) bool { return t.Name == candidate.Name && !slices.Contains(scopes, t.Scope) }) {
					filtered.Tools = append(filtered.Tools, candidate)
				}
			}
			return &filtered, nil
		}
	})
}
