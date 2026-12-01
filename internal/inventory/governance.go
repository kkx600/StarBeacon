package inventory

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
)

type Lifecycle string

const (
	InUse       Lifecycle = "in_use"
	Maintenance Lifecycle = "maintenance"
	Retired     Lifecycle = "retired"
)

func (a Asset) Phase() Lifecycle {
	if a.Lifecycle != "" {
		return a.Lifecycle
	}
	if a.Active {
		return InUse
	}
	return Retired
}

var ErrLifecycle = errors.New("资产状态或归属无效")

func (a Asset) Transition(action string) (Lifecycle, error) {
	switch action {
	case "maintain":
		if a.Phase() == InUse {
			return Maintenance, nil
		}
	case "retire":
		if a.Active {
			return Retired, nil
		}
	case "restore":
		if a.Phase() == Retired || a.Phase() == Maintenance {
			return InUse, nil
		}
	}
	return "", ErrLifecycle
}

type ClaimEvidence struct {
	NetworkID       string    `json:"network_id"`
	NetworkRevision int64     `json:"network_revision"`
	SensorID        string    `json:"sensor_id"`
	RegistrationID  string    `json:"registration_id"`
	EventID         string    `json:"event_id"`
	RawSHA256       string    `json:"raw_sha256"`
	IP              string    `json:"ip"`
	ObservedAt      time.Time `json:"observed_at"`
}

func (e ClaimEvidence) Valid() bool {
	ip, err := netip.ParseAddr(e.IP)
	return err == nil && ip.Zone() == "" && ip.Unmap().String() == e.IP && !ip.IsUnspecified() && !ip.IsMulticast() &&
		contract.ValidID(e.NetworkID) && e.NetworkRevision > 0 && contract.ValidID(e.SensorID) && contract.ValidID(e.RegistrationID) &&
		contract.ValidID(e.EventID) && assessment.ValidDigest(e.RawSHA256) && e.ObservedAt.Year() >= 2000 && e.ObservedAt.Year() <= 2261
}

func (a *Asset) validateGovernance() error {
	if (a.Phase() != InUse && a.Phase() != Maintenance && a.Phase() != Retired) || (a.Phase() != Retired) != a.Active ||
		!optionalID(a.OrganizationID) || !optionalID(a.BusinessID) || a.BusinessID != "" && a.OrganizationID == "" ||
		a.Claim != nil && !a.Claim.Valid() || !validTags(a.Tags) {
		return ErrLifecycle
	}
	slices.Sort(a.Tags)
	return nil
}

type Entity struct {
	Name           string `json:"name"`
	Owner          string `json:"owner"`
	Description    string `json:"description"`
	Active         bool   `json:"active"`
	OrganizationID string `json:"organization_id,omitempty"`
	Criticality    string `json:"criticality,omitempty"`
	ServiceHours   string `json:"service_hours,omitempty"`
}

func (e Entity) Valid(kind string) bool {
	if !name(e.Name) || !text(e.Owner, 128) || !text(e.Description, 1024) {
		return false
	}
	if kind == "organizations" {
		return e.OrganizationID == "" && e.Criticality == "" && e.ServiceHours == ""
	}
	return kind == "businesses" && contract.ValidID(e.OrganizationID) &&
		slices.Contains([]string{"low", "normal", "high", "critical"}, e.Criticality) && text(e.ServiceHours, 256)
}

type GroupRule struct {
	Tags           []string `json:"tags,omitempty"`
	NetworkDomain  string   `json:"network_domain,omitempty"`
	Prefix         string   `json:"prefix,omitempty"`
	OrganizationID string   `json:"organization_id,omitempty"`
	BusinessID     string   `json:"business_id,omitempty"`
}

var ErrGroupRule = errors.New("动态组至少需要一项有效条件，标签、归属和网段条件同时匹配")

func (r *GroupRule) Normalize() error {
	if !validTags(r.Tags) || r.NetworkDomain != "" && !name(r.NetworkDomain) || !optionalID(r.OrganizationID) || !optionalID(r.BusinessID) ||
		len(r.Tags) == 0 && r.NetworkDomain == "" && r.Prefix == "" && r.OrganizationID == "" && r.BusinessID == "" {
		return ErrGroupRule
	}
	if r.Prefix != "" {
		prefix, err := netip.ParsePrefix(r.Prefix)
		if err != nil || prefix.Addr().Is4In6() || r.NetworkDomain == "" {
			return ErrGroupRule
		}
		r.Prefix = prefix.Masked().String()
	}
	slices.Sort(r.Tags)
	return nil
}

func optionalID(id string) bool { return id == "" || contract.ValidID(id) }

func validTags(tags []string) bool {
	if len(tags) > 16 {
		return false
	}
	seen := make(map[string]bool, len(tags))
	for _, tag := range tags {
		if !name(tag) || !text(tag, 48) || seen[tag] {
			return false
		}
		seen[tag] = true
	}
	return true
}

type MembershipQuery struct {
	GroupID, OrganizationID, BusinessID, Cursor string
	At                                          *time.Time
	Limit                                       int
}

func (q MembershipQuery) Valid() bool {
	return optionalID(q.GroupID) && optionalID(q.OrganizationID) && optionalID(q.BusinessID) && optionalID(q.Cursor) &&
		q.Limit >= 1 && q.Limit <= 100 && (q.At == nil || q.At.Year() >= 2000 && !q.At.After(time.Now()))
}

type AddressConflict struct {
	Address       string    `json:"address"`
	NetworkDomain string    `json:"network_domain"`
	PeerID        string    `json:"peer_id"`
	PeerName      string    `json:"peer_name"`
	AssetRevision int64     `json:"asset_revision"`
	PeerRevision  int64     `json:"peer_revision"`
	Since         time.Time `json:"since"`
	Until         time.Time `json:"until"`
}

func MACQuality(value string, shared bool) string {
	mac, err := net.ParseMAC(value)
	if err != nil || len(mac) != 6 || mac[0]&1 == 1 || mac.String() == "00:00:00:00:00:00" {
		return "unknown"
	}
	if shared {
		return "shared"
	}
	if mac[0]&2 == 2 {
		return "locally_administered"
	}
	return "observed"
}
