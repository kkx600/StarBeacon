package governance

import (
	"slices"

	"github.com/kkx600/StarBeacon/internal/contract"
)

const (
	ServiceAlerts    = "alerts.read"
	ServiceTraffic   = "traffic.read"
	ServiceConnector = "connector.read"
)

type ConnectorIdentity struct {
	SensorID       string `json:"sensor_id"`
	RegistrationID string `json:"registration_id"`
	ConnectorID    string `json:"connector_id"`
	DeviceID       string `json:"device_id"`
}

func (c ConnectorIdentity) Valid() bool {
	return contract.ValidID(c.SensorID) && contract.ValidID(c.RegistrationID) && contract.ValidID(c.ConnectorID) && contract.ValidID(c.DeviceID)
}

type ServiceCreate struct {
	Name      string             `json:"name"`
	Kind      string             `json:"kind"`
	Scopes    []string           `json:"scopes"`
	Days      int                `json:"days"`
	Connector *ConnectorIdentity `json:"connector,omitempty"`
}

func (v ServiceCreate) Validate() error {
	if !ValidText(v.Name, 128) {
		return Invalid("服务名称须为 1–128 字节，首尾不能有空格")
	}
	if !ValidServiceDays(v.Days) {
		return Invalid("有效期须为 1–90 天")
	}
	switch v.Kind {
	case "api":
		if v.Connector == nil && len(v.Scopes) >= 1 && len(v.Scopes) <= 2 &&
			(len(v.Scopes) == 1 || v.Scopes[0] != v.Scopes[1]) &&
			!slices.ContainsFunc(v.Scopes, func(s string) bool { return s != ServiceAlerts && s != ServiceTraffic }) {
			return nil
		}
		return Invalid("请至少选择一项授权")
	case "connector":
		if v.Connector != nil && v.Connector.Valid() && slices.Equal(v.Scopes, []string{ServiceConnector}) {
			return nil
		}
	}
	return ErrInput
}

func ValidServiceDays(days int) bool { return days >= 1 && days <= 90 }
