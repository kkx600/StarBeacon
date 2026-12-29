package store

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/model"
)

type AuditQuery struct {
	Start, End       time.Time
	Cursor           string
	Limit            int
	Action, Username string
	Success          *bool
}
type AuditRecord struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id,omitempty"`
	Username  string    `json:"username"`
	Action    string    `json:"action"`
	ObjectID  string    `json:"object_id,omitempty"`
	RequestID string    `json:"request_id"`
	SourceIP  string    `json:"source_ip"`
	UserAgent string    `json:"user_agent"`
	Reason    string    `json:"reason,omitempty"`
	Success   *bool     `json:"success,omitempty"`
	Phase     string    `json:"phase,omitempty"`
	MFA       *bool     `json:"mfa_verified,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}
type AuditResult struct {
	Items      []AuditRecord `json:"items"`
	NextCursor string        `json:"next_cursor"`
}

func (q AuditQuery) Validate() error {
	if q.Start.IsZero() || !q.End.After(q.Start) || q.End.Sub(q.Start) > 31*24*time.Hour || q.Limit < 1 || q.Limit > 100 || len(q.Action) > 128 || len(q.Username) > 64 {
		return fmt.Errorf("单次日志检索范围最多 31 天，每页最多 100 条")
	}
	_, _, e := q.position()
	return e
}

// position 解析续页位置。记录按时间和编号从新到旧排列，游标由上一页最后一条的这两项组成。
func (q AuditQuery) position() (at time.Time, id int64, err error) {
	if q.Cursor == "" {
		return at, 0, nil
	}
	stamp, tail, found := strings.Cut(q.Cursor, ".")
	micros, first := strconv.ParseInt(stamp, 10, 64)
	id, second := strconv.ParseInt(tail, 10, 64)
	if !found || first != nil || second != nil || micros < 1 || id < 1 {
		return at, 0, fmt.Errorf("日志游标无效")
	}
	return time.UnixMicro(micros), id, nil
}
func insertOperationAudit(ctx context.Context, tx pgx.Tx, u model.Principal, action, object, request string) error {
	return insertOperationAuditReason(ctx, tx, u, action, object, request, "")
}

func insertOperationAuditReason(ctx context.Context, tx pgx.Tx, u model.Principal, action, object, request, reason string) error {
	meta := model.RequestMetadataFrom(ctx)
	_, e := tx.Exec(ctx, `INSERT INTO operation_audits(tenant_id,user_id,action,object_id,request_id,source_ip,user_agent,reason,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()+make_interval(days=>COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='operations'),180)))`, u.TenantID, u.ID, action, object, request, meta.SourceIP, meta.UserAgent, reason)
	return e
}
func (p *Postgres) Audits(ctx context.Context, tenant, category string, q AuditQuery) (AuditResult, error) {
	out := AuditResult{Items: []AuditRecord{}}
	if e := q.Validate(); e != nil {
		return out, e
	}
	if category != "operations" && category != "logins" {
		return out, fmt.Errorf("日志类别无效")
	}
	at, last, _ := q.position()
	e := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		args := []any{tenant, q.Start, q.End}
		where := ` WHERE a.tenant_id=$1 AND a.created_at>=$2 AND a.created_at<$3 AND a.expires_at>now()`
		// 只拼接用到的条件，数据库才能按对应的索引读取。
		add := func(clause string, values ...any) {
			for _, value := range values {
				args = append(args, value)
				clause = strings.Replace(clause, "?", "$"+strconv.Itoa(len(args)), 1)
			}
			where += " AND " + clause
		}
		if last > 0 {
			add("(a.created_at,a.id)<(?,?)", at, last)
		}
		query := `SELECT a.id,a.username,a.success,a.request_id,a.source_ip,a.user_agent,a.phase,a.created_at,
			 CASE WHEN a.phase IN ('oidc_verification','oidc_binding','oidc_group') THEN a.mfa_verified END FROM login_audits a`
		if category == "operations" {
			query = `SELECT a.id,a.user_id,COALESCE(u.username,a.user_id),a.action,a.object_id,a.request_id,a.source_ip,a.user_agent,a.reason,a.created_at
			 FROM operation_audits a LEFT JOIN users u ON u.id=a.user_id AND u.tenant_id=a.tenant_id`
			if q.Action != "" {
				add("a.action=?", q.Action)
			}
			if q.Username != "" {
				add("COALESCE(u.username,a.user_id)=?", q.Username)
			}
		} else {
			if q.Username != "" {
				add("a.username=?", q.Username)
			}
			if q.Success != nil {
				add("a.success=?", *q.Success)
			}
		}
		rows, e := tx.Query(ctx, query+where+" ORDER BY a.created_at DESC,a.id DESC LIMIT "+strconv.Itoa(q.Limit+1), args...)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var row AuditRecord
			var id int64
			if category == "operations" {
				e = rows.Scan(&id, &row.UserID, &row.Username, &row.Action, &row.ObjectID, &row.RequestID, &row.SourceIP, &row.UserAgent, &row.Reason, &row.CreatedAt)
			} else {
				e = rows.Scan(&id, &row.Username, &row.Success, &row.RequestID, &row.SourceIP, &row.UserAgent, &row.Phase, &row.CreatedAt, &row.MFA)
				row.Action = "auth.password_verification"
				switch row.Phase {
				case "oidc_verification", "oidc_binding", "oidc_group", "logout", "oidc_logout":
					row.Action = "auth." + row.Phase
				}
			}
			if e != nil {
				return e
			}
			row.ID = strconv.FormatInt(id, 10)
			out.Items = append(out.Items, row)
		}
		return rows.Err()
	})
	if e == nil && len(out.Items) > q.Limit {
		out.Items = out.Items[:q.Limit]
		tail := out.Items[len(out.Items)-1]
		out.NextCursor = strconv.FormatInt(tail.CreatedAt.UnixMicro(), 10) + "." + tail.ID
	}
	return out, e
}
