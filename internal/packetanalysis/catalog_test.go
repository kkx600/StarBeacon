package packetanalysis

import (
	"testing"
	"time"
)

func TestNativeCatalogRequiresCompleteRegisteredProtocolRecords(t *testing.T) {
	now := time.Now().UTC()
	report := readNativeCatalog([]byte("TLS\tTLS\ttls\tT\tT\tT\nQUIC\tQUIC\tquic\tF\tT\tT\nHTTP\tHTTP\thttp\n"), now)
	if report.State != "observed" || report.Version != EngineVersion || report.SHA256 == "" ||
		report.Protocols["tls"] != "enabled" || report.Protocols["quic"] != "disabled" || report.Protocols["http"] != "registered" {
		t.Fatal("原生目录的实际启用状态丢失", report)
	}
	copy := report.clone()
	copy.Protocols["tls"] = "disabled"
	if report.Protocols["tls"] != "enabled" {
		t.Fatal("读取方修改了启动时观察到的目录")
	}
	for _, invalid := range []string{"", "TLS\tTLS\ttls", "TLS\tTLS\ttls\tT\tT\t?\n", "TLS\tTLS\ttls\nTLS\tTLS\ttls\tF\tT\tT\n"} {
		if result := readNativeCatalog([]byte(invalid), now); result.State != "unavailable" || len(result.Protocols) != 0 {
			t.Fatal("目录不完整时不应上报协议状态", result)
		}
	}
}
