package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/store"
)

func failPacketDecryption(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, packetanalysis.ErrKeyReference):
		httpapi.Fail(w, r, 404, "decryption_grant_unavailable", packetanalysis.ErrKeyReference.Error())
	case errors.Is(err, packetanalysis.ErrJobLimit), errors.Is(err, packetanalysis.ErrOutputLimit):
		httpapi.Fail(w, r, 413, "decryption_limit", "原包或解密核验结果超出短期任务预算")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		httpapi.Fail(w, r, 503, "decryption_timeout", "离线解密核验未在授权时限内完成")
	default:
		httpapi.Fail(w, r, 503, "decryption_unavailable", "离线解密核验暂不可用")
	}
}

func (a *API) verifyPacketDecryption(w http.ResponseWriter, r *http.Request) {
	if a.PacketParser == nil || a.PacketKeyReferences == nil || a.PacketStaging == "" {
		failPacketDecryption(w, r, packetanalysis.ErrIsolation)
		return
	}
	var input packetanalysis.DecryptionRequest
	if !incidentQuery(r) || httpapi.Decode(w, r, &input) != nil || input.Validate() != nil {
		httpapi.Fail(w, r, 400, "invalid_decryption_request", "请选择案件、授权引用和一份原包或样本")
		return
	}
	if !a.decryptionBusy.CompareAndSwap(false, true) {
		httpapi.Fail(w, r, 429, "decryption_busy", "离线解密核验正在执行")
		return
	}
	defer a.decryptionBusy.Store(false)
	u := httpapi.Principal(r)
	grant, err := a.PacketKeyReferences.Authorize(input, u.TenantID, u.ID, time.Now())
	if err != nil {
		failPacketDecryption(w, r, err)
		return
	}
	deadline := time.Now().Add(25 * time.Second)
	if grant.ExpiresAt.Before(deadline) {
		deadline = grant.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	evidence, err := a.DB.AuthorizePacketDecryption(ctx, u, input, grant, httpapi.RequestID(r), false)
	if err != nil {
		failPacketDecryption(w, r, err)
		return
	}
	release, err := packetarchive.ReserveStaging(a.PacketStaging, evidence.Evidence.RawBytes)
	if err != nil {
		failPacketDecryption(w, r, err)
		return
	}
	defer release()
	staged, err := os.CreateTemp(a.PacketStaging, ".decryption-evidence-")
	if err != nil {
		failPacketDecryption(w, r, err)
		return
	}
	defer os.Remove(staged.Name())
	defer staged.Close()
	if err := a.stagePacketEvidence(ctx, u.TenantID, evidence, staged); err != nil {
		failPacketDecryption(w, r, err)
		return
	}
	material, err := a.PacketKeyReferences.Load(input, grant, time.Now())
	if err != nil {
		failPacketDecryption(w, r, err)
		return
	}
	defer clear(material)
	findings, err := a.PacketParser.VerifyDecryption(ctx, staged, evidence.Evidence.Kind == "archive", material)
	clear(material)
	if err != nil {
		failPacketDecryption(w, r, err)
		return
	}
	current, err := a.PacketKeyReferences.Authorize(input, u.TenantID, u.ID, time.Now())
	if err != nil || current != grant {
		failPacketDecryption(w, r, packetanalysis.ErrKeyReference)
		return
	}
	if _, err := a.DB.AuthorizePacketDecryption(ctx, u, input, grant, httpapi.RequestID(r), true); err != nil {
		failPacketDecryption(w, r, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"case_id": input.CaseID, "source_id": evidence.Evidence.ID, "source_sha256": evidence.Evidence.RawSHA256,
		"engine_version": packetanalysis.EngineVersion, "observed_at": time.Now().UTC(), "findings": findings})
}

func (a *API) stagePacketEvidence(ctx context.Context, tenant string, evidence store.FrozenPacketEvidence, file *os.File) error {
	if evidence.Archive.ID != "" && a.Packets != nil {
		obj := evidence.Archive.ReadObject()
		if err := packetarchive.ReadRange(ctx, file, obj.Source(a.Packets, a.ColdPackets), obj.Encoding, 0, evidence.Evidence.RawBytes); err != nil {
			return err
		}
		if err := packetarchive.ValidateManifestRawFile(ctx, file, evidence.Archive.Manifest); err != nil {
			return err
		}
	} else if evidence.Sample.ID != "" && a.Samples != nil {
		reader, err := a.Samples.Open(ctx, replay.Key(tenant, evidence.Sample.ID))
		if err != nil {
			return err
		}
		defer reader.Close()
		hash := sha256.New()
		n, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(reader, evidence.Sample.Size+1))
		if err != nil || n != evidence.Sample.Size || hex.EncodeToString(hash.Sum(nil)) != evidence.Evidence.RawSHA256 {
			return packetanalysis.ErrCapture
		}
	} else {
		return packetanalysis.ErrCapture
	}
	return file.Chmod(0444)
}
