package traffic

import (
	"strconv"
	"strings"
)

// 会话没有应用协议时的原因。引擎只能识别它看到了应用数据的会话，区分原因才能判断是网络现象还是识别能力不足。
const (
	ApplicationIdentified   = "identified"
	ApplicationNoData       = "no_data"         // 握手完成后没有传输应用数据，常见于端口探活
	ApplicationNoConnection = "not_established" // 没有建立连接
	ApplicationMidstream    = "midstream"       // 采集开始前已建立，缺少会话开头
	ApplicationUnrecognized = "unrecognized"    // 有应用数据，但不在引擎支持的协议内
	ApplicationNone         = "not_applicable"  // ICMP 等没有应用层
)

// Application 说明会话的应用协议识别结果。Service 按目的端口推测，仅供参考，不参与检索和统计。
type Application struct {
	State   string `json:"state"`
	Service string `json:"service,omitempty"`
}

type tcpFlags struct {
	Client string `json:"tcp_flags_ts"`
	Server string `json:"tcp_flags_tc"`
}

const (
	flagSYN = 0x02
	flagRST = 0x04
	flagPSH = 0x08
)

// attempted 表示引擎检查过应用数据但没有识别出协议。
func applicationOf(kind, transport, protocol string, attempted bool, port uint16, tcp *tcpFlags) *Application {
	transport = strings.ToLower(transport)
	if protocol != "" {
		return &Application{State: ApplicationIdentified}
	}
	// 协议事务、告警和文件事件本身不描述整个会话，不推断缺少应用协议的原因。
	if kind != "flow" || transport == "" {
		return nil
	}
	if transport != "tcp" && transport != "udp" && transport != "sctp" {
		return &Application{State: ApplicationNone}
	}
	out := &Application{State: ApplicationUnrecognized, Service: services[transport][port]}
	if transport != "tcp" || tcp == nil {
		return out
	}
	client, clientErr := strconv.ParseUint(tcp.Client, 16, 16)
	server, serverErr := strconv.ParseUint(tcp.Server, 16, 16)
	if clientErr != nil || serverErr != nil {
		return out
	}
	answered := server&flagSYN != 0
	switch {
	case (client|server)&flagSYN == 0:
		out.State = ApplicationMidstream
	case !answered && (server == 0 || server&flagRST != 0):
		out.State = ApplicationNoConnection
	case (client|server)&flagPSH == 0 && !attempted:
		out.State = ApplicationNoData
	}
	return out
}

// SegmentApplication 说明会话分段的应用协议。分段只在留存时识别少数协议，其余按任意一端的常用端口给出参考。
func SegmentApplication(transport, protocol string, a, b uint16) *Application {
	if protocol != "" {
		return &Application{State: ApplicationIdentified}
	}
	known := services[strings.ToLower(transport)]
	service := known[b]
	if service == "" || known[a] != "" && a < b {
		service = known[a]
	}
	return &Application{State: ApplicationUnrecognized, Service: service}
}

// services 收录内网常见而引擎未必识别的服务端口。
var services = map[string]map[uint16]string{
	"tcp": {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC", 135: "MS-RPC", 139: "NetBIOS", 143: "IMAP", 179: "BGP",
		389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 515: "LPD", 548: "AFP", 554: "RTSP", 587: "SMTP", 631: "IPP", 636: "LDAPS", 853: "DoT", 873: "rsync",
		902: "VMware", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1433: "SQL Server", 1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 2049: "NFS", 2181: "ZooKeeper", 2375: "Docker", 2379: "etcd",
		3128: "HTTP 代理", 3260: "iSCSI", 3306: "MySQL", 3389: "RDP", 4222: "NATS", 5060: "SIP", 5222: "XMPP", 5223: "XMPP", 5432: "PostgreSQL", 5672: "AMQP", 5900: "VNC", 5984: "CouchDB",
		5985: "WinRM", 6379: "Redis", 6443: "Kubernetes API", 7000: "Cassandra", 8000: "海康设备服务", 8080: "HTTP", 8086: "InfluxDB", 8443: "HTTPS", 8883: "MQTT TLS", 9000: "MinIO", 9042: "Cassandra",
		9092: "Kafka", 9100: "打印", 9200: "Elasticsearch", 9300: "Elasticsearch", 9418: "Git", 11211: "Memcached", 15672: "RabbitMQ", 27017: "MongoDB", 37777: "大华设备服务"},
	"udp": {53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 88: "Kerberos", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 161: "SNMP", 162: "SNMP Trap", 443: "QUIC", 500: "IKE", 514: "Syslog",
		546: "DHCPv6", 547: "DHCPv6", 623: "IPMI", 1194: "OpenVPN", 1701: "L2TP", 1812: "RADIUS", 1813: "RADIUS", 1900: "SSDP", 2055: "NetFlow", 3478: "STUN", 3702: "WS-Discovery", 4500: "IPsec NAT-T",
		4739: "IPFIX", 4789: "VXLAN", 5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 6081: "Geneve", 6343: "sFlow", 8472: "VXLAN", 10001: "Ubiquiti 发现", 37020: "海康设备发现", 37810: "大华设备发现", 51820: "WireGuard"},
}
