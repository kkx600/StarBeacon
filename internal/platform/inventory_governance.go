package platform

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/discovery"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) registerInventoryGovernance(m *http.ServeMux) {
	m.HandleFunc("POST /api/v1/inventory/discovery/claim", a.Auth.Require(true, a.claimDiscoveredAsset))
	m.HandleFunc("POST /api/v1/inventory/assets/{id}/lifecycle", a.Auth.Require(true, a.assetLifecycle))
	m.HandleFunc("GET /api/v1/inventory/assets/{id}/conflicts", a.Auth.Require(false, a.assetConflicts))
	m.HandleFunc("GET /api/v1/inventory/membership", a.Auth.Require(false, a.inventoryMembership))
	m.HandleFunc("POST /api/v1/inventory/groups/preview", a.Auth.Require(true, a.inventoryGroupPreview))
}

func (a *API) claimDiscoveredAsset(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Query     discovery.Query `json:"query"`
		IP        string          `json:"ip"`
		EventID   string          `json:"event_id"`
		RawSHA256 string          `json:"raw_sha256"`
		Name      string          `json:"name"`
	}
	if httpapi.Decode(w, r, &input) != nil || input.Query.Validate() != nil ||
		!contract.ValidID(input.EventID) || !assessment.ValidDigest(input.RawSHA256) ||
		input.Name == "" || strings.TrimSpace(input.Name) != input.Name || len([]rune(input.Name)) > 128 {
		inventoryFailure(w, r, discovery.ErrInput)
		return
	}
	ip, err := netip.ParseAddr(input.IP)
	prefix, _ := netip.ParsePrefix(input.Query.Prefix)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != input.IP || !prefix.Contains(ip) {
		inventoryFailure(w, r, discovery.ErrInput)
		return
	}
	if a.DB == nil || a.ES == nil || a.Redis == nil {
		inventoryFailure(w, r, errors.New("发现证据存储未就绪"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	u := httpapi.Principal(r)
	query := input.Query
	query.Prefix = netip.PrefixFrom(ip, ip.BitLen()).String()
	scope, err := a.DB.DiscoveryScope(ctx, u, query, nil, "")
	if err != nil {
		discoveryFailure(w, r, err)
		return
	}
	release, err := a.discoverySlot(ctx, u.TenantID)
	if err != nil {
		discoveryFailure(w, r, err)
		return
	}
	defer release()
	result, err := a.ES.DiscoverAddresses(ctx, u.TenantID, query)
	if err != nil {
		discoveryFailure(w, r, err)
		return
	}
	if len(result.Addresses) != 1 || result.Addresses[0].IP != input.IP {
		inventoryFailure(w, r, store.ErrConflict)
		return
	}
	observed := result.Addresses[0].Last
	if observed.EventID != input.EventID || observed.RawSHA256 != input.RawSHA256 {
		inventoryFailure(w, r, store.ErrConflict)
		return
	}
	if err := a.discoverySession(ctx, r, u); err != nil {
		discoveryFailure(w, r, err)
		return
	}
	proof := inventory.ClaimEvidence{NetworkID: scope.NetworkID, NetworkRevision: scope.NetworkRevision, SensorID: scope.SensorID,
		RegistrationID: scope.RegistrationID, EventID: observed.EventID, RawSHA256: observed.RawSHA256, IP: input.IP, ObservedAt: observed.ObservedAt.UTC()}
	item, err := a.DB.ClaimAsset(ctx, u, query, scope, proof, input.Name, httpapi.RequestID(r))
	if err != nil {
		inventoryFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusCreated, item)
}

func (a *API) assetLifecycle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var input struct {
		ExpectedRevision int64  `json:"expected_revision"`
		Action           string `json:"action"`
	}
	if !contract.ValidID(id) || httpapi.Decode(w, r, &input) != nil || input.ExpectedRevision < 1 ||
		(input.Action != "maintain" && input.Action != "retire" && input.Action != "restore") {
		inventoryFailure(w, r, inventory.ErrLifecycle)
		return
	}
	value, err := a.DB.ChangeAssetLifecycle(r.Context(), httpapi.Principal(r), id, input.ExpectedRevision, input.Action, httpapi.RequestID(r))
	if err != nil {
		inventoryFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, value)
}

func (a *API) assetConflicts(w http.ResponseWriter, r *http.Request) {
	params := r.URL.Query()
	end := time.Now().UTC()
	var err error
	if value := params.Get("end"); value != "" {
		end, err = time.Parse(time.RFC3339Nano, value)
		if err != nil {
			inventoryFailure(w, r, inventory.ErrLifecycle)
			return
		}
	}
	start := end.Add(-24 * time.Hour)
	if value := params.Get("start"); value != "" {
		start, err = time.Parse(time.RFC3339Nano, value)
		if err != nil {
			inventoryFailure(w, r, inventory.ErrLifecycle)
			return
		}
	}
	value, err := a.DB.AssetConflicts(r.Context(), httpapi.Principal(r), r.PathValue("id"), start, end)
	if err != nil {
		inventoryFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, value)
}

func (a *API) inventoryMembership(w http.ResponseWriter, r *http.Request) {
	limit, ok := requestListLimit(w, r)
	if !ok {
		return
	}
	params := r.URL.Query()
	q := inventory.MembershipQuery{GroupID: params.Get("group_id"), OrganizationID: params.Get("organization_id"),
		BusinessID: params.Get("business_id"), Cursor: params.Get("cursor"), Limit: limit}
	if value := params.Get("at"); value != "" {
		at, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			inventoryFailure(w, r, inventory.ErrLifecycle)
			return
		}
		q.At = &at
	}
	if !q.Valid() {
		inventoryFailure(w, r, inventory.ErrLifecycle)
		return
	}
	value, err := a.DB.InventoryMembership(r.Context(), httpapi.Principal(r), q)
	if err != nil {
		inventoryFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, value)
}

func (a *API) inventoryGroupPreview(w http.ResponseWriter, r *http.Request) {
	var rule inventory.GroupRule
	if httpapi.Decode(w, r, &rule) != nil || rule.Normalize() != nil {
		inventoryFailure(w, r, inventory.ErrGroupRule)
		return
	}
	count, err := a.DB.PreviewInventoryGroup(r.Context(), httpapi.Principal(r), rule)
	if err != nil {
		inventoryFailure(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"count": min(count, store.GroupPreviewLimit), "truncated": count > store.GroupPreviewLimit})
}

func inventoryFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, response.ErrPermission):
		httpapi.Fail(w, r, http.StatusForbidden, "permission_denied", "当前账号没有此资产权限")
	case errors.Is(err, store.ErrAssetPreserved):
		httpapi.Fail(w, r, http.StatusConflict, "asset_preserved", err.Error())
	case errors.Is(err, inventory.ErrLifecycle), errors.Is(err, inventory.ErrGroupRule), errors.Is(err, discovery.ErrInput):
		httpapi.Fail(w, r, http.StatusBadRequest, "invalid_inventory", err.Error())
	default:
		operationError(w, r, err)
	}
}
