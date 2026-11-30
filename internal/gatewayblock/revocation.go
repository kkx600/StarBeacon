package gatewayblock

import (
	"context"
	"encoding/json"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
)

const RevokeKind = "gateway.revoke_flow"

type Revocation struct {
	OriginalTaskID string    `json:"original_task_id"`
	ConfigSHA256   string    `json:"config_sha256"`
	Flow           Flow      `json:"flow"`
	LeaseUntil     time.Time `json:"lease_until"`
	VerifyExpired  bool      `json:"verify_expired,omitempty"`
}

var revocationFields = []string{"original_task_id", "config_sha256", "flow", "source_ip", "source_port", "destination_ip", "destination_port", "transport", "lease_until", "verify_expired"}

func ReadRevocation(raw []byte, issued, expires time.Time) (Revocation, error) {
	var v Revocation
	if contract.JSONFields(string(raw), revocationFields, 4096) != nil || json.Unmarshal(raw, &v) != nil ||
		!contract.ValidID(v.OriginalTaskID) || !ValidDigest(v.ConfigSHA256) || !v.Flow.Valid() ||
		v.LeaseUntil.IsZero() || !v.VerifyExpired && (!v.LeaseUntil.After(issued) || v.LeaseUntil.After(issued.Add(time.Minute))) ||
		v.VerifyExpired && (v.LeaseUntil.After(issued) || issued.Sub(v.LeaseUntil) > 15*time.Minute) ||
		!expires.After(issued) || expires.Sub(issued) > DispatchWindow {
		return v, ErrInput
	}
	return v, nil
}

type RevocationResult struct {
	Revocation
	State      string    `json:"state"`
	VerifiedAt time.Time `json:"verified_at"`
}

func ReadRevocationResult(raw []byte, v Revocation, issued, expires, finished time.Time) (RevocationResult, error) {
	var result RevocationResult
	fields := append(append([]string{}, revocationFields...), "state", "verified_at")
	if contract.JSONFields(string(raw), fields, 4096) != nil || json.Unmarshal(raw, &result) != nil ||
		result.OriginalTaskID != v.OriginalTaskID || result.ConfigSHA256 != v.ConfigSHA256 || result.Flow != v.Flow ||
		!result.LeaseUntil.Equal(v.LeaseUntil) || result.VerifyExpired != v.VerifyExpired || result.VerifiedAt.Before(issued.Add(-2*time.Second)) ||
		result.VerifiedAt.After(expires) || result.VerifiedAt.After(finished) ||
		result.State != revocationState(result.VerifiedAt, v.LeaseUntil) {
		return RevocationResult{}, ErrUnknown
	}
	return result, nil
}

func revocationState(verified, leaseUntil time.Time) string {
	if !verified.Before(leaseUntil) {
		return "expired"
	}
	return "revoked"
}

func (s *Service) readRevocationElement(ctx context.Context, flow Flow) (*nftElement, error) {
	raw, err := s.nft(ctx, "-j", "-n", "list", "set", "inet", table, flow.setName())
	set := readTimedSet(raw, flow)
	if err != nil || set == nil {
		return nil, ErrUnknown
	}
	var match *nftElement
	for _, entry := range set.Elem {
		if len(entry.Element.Val.Concat) != 4 {
			return nil, ErrUnknown
		}
		if entry.Element.matches(flow) {
			if match != nil {
				return nil, ErrUnknown
			}
			item := entry.Element
			match = &item
		}
	}
	return match, nil
}

// 撤销与限时写入共用本地互斥。只解除原任务归属的条目，结果由独立读取确定。
func (s *Service) Revoke(ctx context.Context, v Revocation, expires time.Time) (RevocationResult, string, error) {
	if s == nil {
		return RevocationResult{}, "gateway_unavailable", ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	config, err := s.local()
	if err != nil {
		return RevocationResult{}, "gateway_unavailable", err
	}
	if !contract.ValidID(v.OriginalTaskID) || !v.Flow.Valid() || !config.Scope.Allows(v.Flow) ||
		config.Binding().ConfigSHA256 != v.ConfigSHA256 {
		return RevocationResult{}, "gateway_scope_changed", ErrIneligible
	}
	call, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	item, err := s.readRevocationElement(call, v.Flow)
	if err != nil {
		return RevocationResult{}, "result_unknown", ErrUnknown
	}
	if item != nil {
		if v.VerifyExpired {
			return RevocationResult{}, "result_unknown", ErrUnknown
		}
		now := time.Now()
		if item.Comment != v.OriginalTaskID || item.Timeout < 1 || item.Timeout > 60 ||
			item.Expires < 1 || item.Expires > int(v.LeaseUntil.Sub(now)/time.Second)+1 ||
			!now.Before(v.LeaseUntil) || call.Err() != nil {
			return RevocationResult{}, "result_unknown", ErrUnknown
		}
		write, done := context.WithDeadline(call, v.LeaseUntil)
		_, _ = s.nft(write, "delete", "element", "inet", table, v.Flow.setName(), "{", v.Flow.tuple(), "}")
		done()
		if item, err = s.readRevocationElement(call, v.Flow); err != nil || item != nil {
			return RevocationResult{}, "result_unknown", ErrUnknown
		}
	}
	verified := time.Now().UTC()
	if verified.After(expires) {
		return RevocationResult{}, "result_unknown", ErrUnknown
	}
	return RevocationResult{Revocation: v, State: revocationState(verified, v.LeaseUntil), VerifiedAt: verified}, "", nil
}
