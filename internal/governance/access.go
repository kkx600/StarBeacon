// Package governance 定义租户角色、身份绑定与服务凭据的工程契约。
package governance

import (
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
)

const (
	Administrator = "admin"
	Operator      = "security_operator"
	Auditor       = "auditor"
	Viewer        = "viewer"
)

var (
	ErrInput    = errors.New("请核对身份、角色和权限配置")
	ErrDenied   = errors.New("当前身份没有所需授权")
	ErrMissing  = errors.New("授权记录不存在")
	permissions = []string{model.ObserveAccess, model.EvidenceAccess, model.ExportAccess, model.IncidentAccess, model.DecisionAccess, model.ReportReadAccess, model.AuditReadAccess}
)

type Role struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Revision int64  `json:"revision"`
	Builtin  bool   `json:"builtin"`
	Enabled  bool   `json:"enabled"`
	model.AccessProfile
}

type RoleChange struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ExpectedRevision int64  `json:"expected_revision"`
	Enabled          bool   `json:"enabled"`
	model.AccessProfile
}

func Builtins() []Role {
	return []Role{
		{ID: Administrator, Name: "管理员", Builtin: true, Enabled: true, AccessProfile: model.AccessProfile{Permissions: slices.Clone(permissions)}},
		{ID: Operator, Name: "安全运营员", Builtin: true, Enabled: true, AccessProfile: model.AccessProfile{Permissions: []string{model.ObserveAccess, model.IncidentAccess, model.ReportReadAccess}}},
		{ID: Auditor, Name: "审计员", Builtin: true, Enabled: true, AccessProfile: model.AccessProfile{Permissions: []string{model.AuditReadAccess, model.ReportReadAccess}}},
		{ID: Viewer, Name: "只读用户", Builtin: true, Enabled: true, AccessProfile: model.AccessProfile{Permissions: []string{model.ObserveAccess, model.ReportReadAccess}}},
	}
}

func Builtin(id string) (Role, bool) {
	for _, role := range Builtins() {
		if role.ID == id {
			return role, true
		}
	}
	return Role{}, false
}

func ValidText(value string, size int) bool {
	return len(value) > 0 && len(value) <= size && utf8.ValidString(value) && strings.TrimSpace(value) == value &&
		strings.IndexFunc(value, unicode.IsControl) < 0
}

func (c RoleChange) Validate() error {
	if !contract.ValidID(c.ID) || !strings.HasPrefix(c.ID, "role_") || !ValidText(c.Name, 128) || c.ExpectedRevision < 0 ||
		len(c.Permissions) == 0 || len(c.Permissions) > len(permissions) || c.AssetGroup != "" && !contract.ValidID(c.AssetGroup) {
		return ErrInput
	}
	seen := make(map[string]bool, len(c.Permissions))
	for _, permission := range c.Permissions {
		if !slices.Contains(permissions, permission) || seen[permission] {
			return ErrInput
		}
		// 资产组限定用于观察、证据和已发布报告读取。审批、导出与自动策略采用租户范围。
		if c.AssetGroup != "" && permission != model.ObserveAccess && permission != model.EvidenceAccess && permission != model.ReportReadAccess {
			return ErrInput
		}
		seen[permission] = true
	}
	if seen[model.EvidenceAccess] && !seen[model.ObserveAccess] || seen[model.ExportAccess] && !seen[model.ObserveAccess] ||
		c.AssetGroup != "" && !seen[model.ObserveAccess] {
		return ErrInput
	}
	return nil
}

func (r Role) Grants(permission string) bool {
	return r.Enabled && slices.Contains(r.Permissions, permission)
}

type Assignment struct {
	UserID           string `json:"user_id"`
	RoleID           string `json:"role_id"`
	ExpectedRevision int64  `json:"expected_revision"`
}

type FederationLink struct {
	UserID           string `json:"user_id"`
	Issuer           string `json:"issuer"`
	Subject          string `json:"subject"`
	Enabled          bool   `json:"enabled"`
	ExpectedRevision int64  `json:"expected_revision"`
}

type GroupMapping struct {
	RoleID           string `json:"role_id"`
	Group            string `json:"group"`
	Priority         int    `json:"priority"`
	Enabled          bool   `json:"enabled"`
	ExpectedRevision int64  `json:"expected_revision"`
}
