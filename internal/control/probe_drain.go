package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
)

const ProbeDrainKind = "probe.drain"

var ErrProbeDrain = errors.New("探针排空参数或回执无效")

type ProbeDrain struct {
	OperationID string `json:"operation_id"`
	SettingsSHA string `json:"settings_sha256"`
}

type ProbeDrainProof struct {
	OperationID string          `json:"operation_id"`
	Settings    CaptureSettings `json:"settings"`
}

type ProbeDrainStatus struct {
	OperationID string    `json:"operation_id"`
	SettingsSHA string    `json:"settings_sha256"`
	ObservedAt  time.Time `json:"observed_at"`
	State       string    `json:"state"`
}

func ReadProbeDrain(raw json.RawMessage) (ProbeDrain, error) {
	var input ProbeDrain
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || !contract.ValidID(input.OperationID) || !captureDigest(input.SettingsSHA) {
		return input, ErrProbeDrain
	}
	return input, nil
}

func (p ProbeDrainProof) Validate(input ProbeDrain) error {
	if p.OperationID != input.OperationID || p.Settings.Validate() != nil || CaptureSettingsDigest(p.Settings) != input.SettingsSHA {
		return ErrProbeDrain
	}
	return nil
}

func (s ProbeDrainStatus) Ready(input ProbeDrain, now time.Time) bool {
	return s.OperationID == input.OperationID && s.SettingsSHA == input.SettingsSHA && s.State == "drained" &&
		!s.ObservedAt.Before(now.Add(-35*time.Second)) && !s.ObservedAt.After(now.Add(5*time.Second))
}
