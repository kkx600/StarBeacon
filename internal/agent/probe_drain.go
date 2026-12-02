package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/response"
	bolt "go.etcd.io/bbolt"
)

var probeDrainKey = []byte("probe_drain")

type ProbeDrain struct {
	snapshot  atomic.Pointer[control.ProbeDrainProof]
	wal       *WAL
	stop      context.CancelFunc
	inputs    <-chan struct{}
	packets   *PacketArchiveController
	meter     *flowCapture
	everMeter bool
}

func openProbeDrain(wal *WAL, stop context.CancelFunc, inputs <-chan struct{}) (*ProbeDrain, error) {
	d := &ProbeDrain{wal: wal, stop: stop, inputs: inputs}
	err := wal.DB.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket([]byte("meta")).Get(probeDrainKey)
		if raw == nil {
			return nil
		}
		var marker control.ProbeDrainProof
		if json.Unmarshal(raw, &marker) != nil || !contract.ValidID(marker.OperationID) || marker.Settings.Validate() != nil {
			return control.ErrProbeDrain
		}
		d.snapshot.Store(&marker)
		stop()
		return nil
	})
	return d, err
}

func (d *ProbeDrain) active() bool { return d != nil && d.snapshot.Load() != nil }

func (d *ProbeDrain) allows(kind string) bool {
	return !d.active() || kind == control.ProbeDrainKind || kind == "diagnostics" ||
		kind == "response.read" || kind == response.IsolationReadKind || response.ReleasesLease(kind) || kind == gatewayblock.RevokeKind
}

func (d *ProbeDrain) begin(ctx context.Context, capture *CaptureSupervisor, input control.ProbeDrain) (json.RawMessage, string, error) {
	if d == nil || capture == nil {
		return nil, "probe_drain_unavailable", control.ErrProbeDrain
	}
	if !capture.op.TryLock() {
		return nil, "capture_operation_in_progress", ErrCaptureBusy
	}
	defer capture.op.Unlock()
	if !capture.Engine.ruleApplyMu.TryLock() {
		return nil, "capture_operation_in_progress", ErrCaptureBusy
	}
	defer capture.Engine.ruleApplyMu.Unlock()
	proof := d.snapshot.Load()
	if proof == nil {
		if _, err := os.Lstat(capture.Engine.ruleJournalPath()); !errors.Is(err, os.ErrNotExist) {
			return nil, "rule_recovery_required", control.ErrProbeDrain
		}
		current := capture.Snapshot()
		if current.AppliedSettings == nil || current.Revision != current.AppliedRevision ||
			current.Status != "running" && current.Status != "stopped" || current.Status == "running" && capture.Check(ctx) != nil {
			return nil, "capture_application_unconfirmed", control.ErrProbeDrain
		}
		proof = &control.ProbeDrainProof{OperationID: input.OperationID, Settings: control.CaptureSettings(*current.AppliedSettings)}
		if proof.Validate(input) != nil {
			return nil, "capture_configuration_changed", control.ErrProbeDrain
		}
		raw, _ := json.Marshal(proof)
		if err := d.wal.DB.Update(func(tx *bolt.Tx) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return tx.Bucket([]byte("meta")).Put(probeDrainKey, raw)
		}); err != nil {
			return nil, "local_storage_unavailable", err
		}
		d.snapshot.Store(proof)
	}
	if proof.Validate(input) != nil {
		return nil, "probe_drain_conflict", control.ErrProbeDrain
	}
	d.stop()
	capture.suspend(ctx)
	raw, err := json.Marshal(proof)
	return raw, "", err
}

func (d *ProbeDrain) status(capture *CaptureSupervisor) *control.ProbeDrainStatus {
	proof := d.snapshot.Load()
	if proof == nil {
		return nil
	}
	status := &control.ProbeDrainStatus{OperationID: proof.OperationID, SettingsSHA: control.CaptureSettingsDigest(proof.Settings), ObservedAt: time.Now().UTC(), State: "settling_inputs"}
	select {
	case <-d.inputs:
	default:
		return status
	}
	if d.packets != nil {
		select {
		case <-d.packets.done:
		default:
			return status
		}
	}
	v := capture.Snapshot()
	if v.Status != "stopped" || v.PID != 0 || v.RotationPending {
		return status
	}
	for _, name := range []string{capture.Engine.Config.SuricataPIDFile, capture.Engine.Config.SuricataSocket, capture.rotationPath()} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return status
		}
	}
	status.State = "pending_source"
	if !eveDrained(d.wal, capture.Engine.Config.EVEPath) {
		return status
	}
	status.State = "pending_upload"
	if count, bytes, err := d.wal.Stats(); err != nil || count != 0 || bytes != 0 {
		return status
	}
	if d.packets != nil {
		if n, err := d.packets.Spool.Unconfirmed(); err != nil || n != 0 {
			return status
		}
	}
	if d.everMeter {
		d.wal.mu.RLock()
		failed := d.wal.failures["application_meter_queue_unavailable"]
		d.wal.mu.RUnlock()
		if d.meter == nil || failed {
			return status
		}
		if id, _, err := d.meter.queue.next(); err != nil || id != nil {
			return status
		}
	}
	status.State = "pending_release"
	if d.wal.DB.View(probeLeasesReleased) != nil {
		return status
	}
	status.State = "drained"
	return status
}

func eveDrained(wal *WAL, path string) bool {
	source, err := wal.Source()
	if err != nil {
		return false
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return source == (Source{})
	}
	return err == nil && info.Mode().IsRegular() && (source == (Source{}) && info.Size() == 0 ||
		source.FileID == fileID(info) && source.Offset == uint64(info.Size()) &&
			(source.Offset == 0 && source.PrefixBytes == 0 || source.PrefixBytes > 0 && source.PrefixBytes <= 4096 && verifyCapturePrefix(path, source) == nil))
}

func probeLeasesReleased(tx *bolt.Tx) error {
	leases := tx.Bucket([]byte("response_leases"))
	if leases == nil {
		return nil
	}
	return leases.ForEach(func(_ []byte, raw []byte) error {
		var lease responseRecord
		if json.Unmarshal(raw, &lease) != nil || lease.Status != "revoked" && lease.Status != "expired" || lease.Result == nil ||
			lease.Result.Validate(lease.Action, lease.Action.ReadKind(), lease.CheckedAt) != nil || lease.Result.Observation.State != lease.Status {
			return control.ErrProbeDrain
		}
		return nil
	})
}
