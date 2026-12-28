package traffic

import "testing"

func TestApplicationExplainsMissingProtocol(t *testing.T) {
	for name, row := range map[string]struct{ raw, state, service string }{
		"已识别":   {`{"event_type":"flow","proto":"TCP","app_proto":"ssh","dest_port":22}`, ApplicationIdentified, ""},
		"端口探活":  {`{"event_type":"flow","proto":"TCP","dest_port":80,"tcp":{"tcp_flags_ts":"13","tcp_flags_tc":"13"}}`, ApplicationNoData, "HTTP"},
		"无应答":   {`{"event_type":"flow","proto":"TCP","dest_port":443,"tcp":{"tcp_flags_ts":"02","tcp_flags_tc":"00"}}`, ApplicationNoConnection, "HTTPS"},
		"被拒绝":   {`{"event_type":"flow","proto":"TCP","dest_port":3306,"tcp":{"tcp_flags_ts":"02","tcp_flags_tc":"14"}}`, ApplicationNoConnection, "MySQL"},
		"中途接入":  {`{"event_type":"flow","proto":"TCP","dest_port":6379,"tcp":{"tcp_flags_ts":"18","tcp_flags_tc":"10"}}`, ApplicationMidstream, "Redis"},
		"有数据":   {`{"event_type":"flow","proto":"TCP","app_proto":"failed","dest_port":13500,"tcp":{"tcp_flags_ts":"1b","tcp_flags_tc":"1b"}}`, ApplicationUnrecognized, ""},
		"私有协议":  {`{"event_type":"flow","proto":"UDP","app_proto":"failed","dest_port":37020}`, ApplicationUnrecognized, "海康设备发现"},
		"没有应用层": {`{"event_type":"flow","proto":"ICMP"}`, ApplicationNone, ""},
	} {
		got := Parse(row.raw).Application
		if got == nil || got.State != row.state || got.Service != row.service {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// 告警和协议事务不描述整个会话。
	if got := Parse(`{"event_type":"alert","proto":"TCP","dest_port":80}`).Application; got != nil {
		t.Fatal("告警被当作会话推断", got)
	}
}

func TestSegmentApplicationUsesEitherPortAsReference(t *testing.T) {
	for _, c := range []struct {
		transport, protocol string
		a, b                uint16
		want                Application
	}{
		{"tcp", "tls", 443, 50000, Application{State: ApplicationIdentified}},
		{"tcp", "", 3306, 50000, Application{State: ApplicationUnrecognized, Service: "MySQL"}},
		{"tcp", "", 50000, 3306, Application{State: ApplicationUnrecognized, Service: "MySQL"}},
		{"tcp", "", 22, 9200, Application{State: ApplicationUnrecognized, Service: "SSH"}},
		{"udp", "", 50000, 50001, Application{State: ApplicationUnrecognized}},
	} {
		if got := SegmentApplication(c.transport, c.protocol, c.a, c.b); *got != c.want {
			t.Error("分段应用协议说明不正确", c, got)
		}
	}
}
