package control

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
)

const RuleQualityCapability = "rules.quality.v1"

const RuleRollbackCapability = "rules.rollback.v1"

// RuleRollback 随本次发布携带独立签名。只有这一台的这次装载明确失败才能执行，不能单独投递。
type RuleRollback struct {
	ID            string     `json:"id"`
	Deployment    int64      `json:"deployment"`
	SourceTaskID  string     `json:"source_task_id"`
	PackageID     string     `json:"package_id"`
	Revision      int64      `json:"revision"`
	RuleCount     int        `json:"rule_count"`
	SHA256        string     `json:"sha256"`
	ProfileSHA256 string     `json:"profile_sha256"`
	ValidUntil    *time.Time `json:"valid_until,omitempty"`
	Signature     []byte     `json:"signature"`
}

func (r RuleRollback) valid(a *RuleAuthorization) bool {
	return a.Deployment > 0 && r.Deployment > a.Deployment && r.Deployment == a.Deployment+1 &&
		contract.ValidID(r.ID) && contract.ValidID(r.SourceTaskID) && r.ID != r.SourceTaskID &&
		contract.ValidID(r.PackageID) && r.Revision > 0 && r.RuleCount > 0 && r.SHA256 == a.ExpectedRulesSHA256 &&
		len(r.ProfileSHA256) == 64 && len(r.Signature) == ed25519.SignatureSize
}

func (r RuleRollback) material(c Command, p RulePackage) []byte {
	r.Signature = nil
	// 纳入外层任务身份、目标摘要和配置，使同一旧包的授权不能移植到其他发布。
	data, _ := json.Marshal(struct {
		Schema, Tenant, Sensor, Registration, Task, Target, Config, Profile string
		Expires                                                             time.Time
		Rollback                                                            RuleRollback
	}{RuleRollbackCapability, c.TenantID, c.SensorID, c.RegistrationID, c.ID, p.SHA256,
		p.Authorization.ConfigSHA256, p.Authorization.ProfileSHA256, c.ExpiresAt, r})
	return data
}

func (r *RuleRollback) Sign(c Command, p RulePackage, key ed25519.PrivateKey) {
	r.Signature = ed25519.Sign(key, r.material(c, p))
}

func (r *RuleRollback) verify(c Command, p RulePackage, key ed25519.PublicKey) bool {
	return r == nil || r.ID != c.ID && r.SourceTaskID != c.ID && r.SHA256 != p.SHA256 &&
		ed25519.Verify(key, r.material(c, p), r.Signature)
}

func (r RuleRollback) Effective(at time.Time) bool {
	return r.ValidUntil == nil || at.Before(*r.ValidUntil)
}

// 例外改变阈值文件，原包和候选包的离线剖面可能不同。
func (a *RuleAuthorization) ReconcileProfile(current string) string {
	if a.Rollback != nil && a.Rollback.SHA256 == current {
		return a.Rollback.ProfileSHA256
	}
	return a.ProfileSHA256
}

func RuleCount(text string) int {
	count := 0
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			count++
		}
	}
	return count
}
