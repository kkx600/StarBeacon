package response

import (
	"errors"
	"strings"

	"github.com/kkx600/StarBeacon/internal/contract"
)

var ErrDeviceScope = errors.New("联动设备的网络域或观测探针绑定需重新核对")

type DeviceScope struct {
	SensorID               string `json:"sensor_id"`
	RegistrationID         string `json:"registration_id"`
	ConnectorID            string `json:"connector_id"`
	DeviceID               string `json:"device_id"`
	ConfigSHA256           string `json:"config_sha256"`
	NetworkDomain          string `json:"network_domain"`
	ObserverSensorID       string `json:"observer_sensor_id"`
	ObserverRegistrationID string `json:"observer_registration_id"`
}

func (s DeviceScope) Validate() error {
	for _, value := range []string{s.SensorID, s.RegistrationID, s.ConnectorID, s.DeviceID, s.ObserverSensorID, s.ObserverRegistrationID} {
		if !contract.ValidID(value) {
			return ErrInput
		}
	}
	if !validHash(s.ConfigSHA256) || !validText(s.NetworkDomain, 128) || len(s.NetworkDomain) > 128 || strings.TrimSpace(s.NetworkDomain) != s.NetworkDomain {
		return ErrInput
	}
	return nil
}

type DeviceScopeChange struct {
	DeviceScope
	ExpectedRevision int64 `json:"expected_revision"`
}

type DeviceScopeRecord struct {
	DeviceScope
	Revision  int64  `json:"revision"`
	UpdatedBy string `json:"updated_by"`
}

type DeviceScopeView struct {
	Item    *DeviceScopeRecord `json:"item"`
	Domains []string           `json:"domains"`
}
