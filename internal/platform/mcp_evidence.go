package platform

import (
	"context"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/mcpaccess"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (a *API) MCPEvidence(ctx context.Context, identity mcpaccess.Identity, kind, id string) (any, error) {
	if !slices.Contains(identity.GrantedScopes, "evidence:read") {
		return nil, mcpaccess.ErrDenied
	}
	owner, err := a.DB.MCPEvidenceOwner(ctx, identity, "evidence:read")
	if err != nil {
		return nil, err
	}
	switch kind {
	case "incidents":
		item, err := a.DB.Incident(ctx, owner, id)
		return struct {
			ID       string                   `json:"id"`
			Title    string                   `json:"title"`
			State    string                   `json:"state"`
			Revision int64                    `json:"revision"`
			Alerts   []incident.AlertEvidence `json:"alerts"`
		}{item.ID, item.Spec.Title, item.Spec.Status, item.Revision, item.Alerts}, err
	case "packet-analysis":
		item, err := a.DB.PacketAnalysis(ctx, owner, id)
		return struct {
			ID        string                   `json:"id"`
			State     string                   `json:"state"`
			Artifact  *packetanalysis.Artifact `json:"artifact,omitempty"`
			HoldUntil time.Time                `json:"hold_until,omitzero"`
			ExpiresAt time.Time                `json:"expires_at"`
		}{item.ID, item.State, item.Artifact, item.HoldUntil, item.ExpiresAt}, err
	default:
		return nil, mcpaccess.ErrDenied
	}
}

func (a *API) MCPAuthorizeEvidenceDownload(ctx context.Context, identity mcpaccess.Identity, id string) (any, error) {
	if !slices.Contains(identity.GrantedScopes, "evidence:download") {
		return nil, mcpaccess.ErrDenied
	}
	owner, err := a.DB.MCPEvidenceOwner(ctx, identity, "evidence:download")
	if err != nil {
		return nil, err
	}
	grant, err := a.DB.AuthorizePacketAnalysisDownload(ctx, owner, id, model.RequestMetadataFrom(ctx).RequestID)
	if err != nil {
		return nil, err
	}
	return struct {
		store.PacketAnalysisDownloadGrant
		Method  string `json:"method"`
		Path    string `json:"path"`
		Session string `json:"session"`
	}{grant, "POST", "/api/v1/packet-analysis/jobs/" + id + "/download", "owner"}, nil
}
