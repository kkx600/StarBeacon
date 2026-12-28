package packetanalysis

import (
	"context"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

const conversationRows = 4000

// BrowseOrigin 说明逐包内容来自哪里。Kind 为 archive 表示从原包归档中取出的会话，event 表示由事件自带的载荷拼成。
type BrowseOrigin struct {
	Kind     string   `json:"kind"`
	Archives []string `json:"archives,omitempty"`
	Limited  bool     `json:"limited,omitempty"`
}

// Conversation 是一条会话的双向应用内容。Protocol 是用于拼接的协议，Protocols 是解析器识别出的全部协议。
type Conversation struct {
	BrowseFollow
	Protocol  string        `json:"protocol"`
	Protocols []string      `json:"protocols"`
	Packets   int           `json:"packets"`
	StartedAt *time.Time    `json:"started_at,omitempty"`
	Origin    *BrowseOrigin `json:"origin,omitempty"`
}

// 能还原出完整消息的协议排在传输层之前。
var followOrder = []string{"HTTP3", "HTTP2", "HTTP", "WebSocket", "SIP", "TLS", "QUIC", "TCP", "UDP"}

// transportOnly 是没有识别出应用协议时解析器显示的名称。
var transportOnly = []string{"TCP", "UDP", "Data", "DATA"}

// Conversation 还原离指定时刻最近的一次应用交互所在的数据流。
func (s *BrowseSession) Conversation(ctx context.Context, at time.Time) (Conversation, error) {
	out := Conversation{Protocols: []string{}, Packets: s.total, StartedAt: s.start, Origin: s.origin}
	out.Segments = []BrowseSegment{}
	rows, err := s.rows(ctx, "", 0, conversationRows)
	if err != nil || len(rows) == 0 {
		return out, err
	}
	target := 0.0
	if s.start != nil {
		target = at.Sub(*s.start).Seconds()
	}
	times, nearest, distance := make(map[int]string, len(rows)), 0, math.Inf(1)
	for _, row := range rows {
		times[row.Number] = row.Time
		if slices.Contains(transportOnly, row.Protocol) {
			continue
		}
		if !slices.Contains(out.Protocols, row.Protocol) {
			out.Protocols = append(out.Protocols, row.Protocol)
		}
		if seconds, err := strconv.ParseFloat(row.Time, 64); err == nil && math.Abs(seconds-target) < distance {
			nearest, distance = row.Number, math.Abs(seconds-target)
		}
	}
	if nearest == 0 {
		nearest = rows[len(rows)-1].Number
	}
	frame, err := s.Frame(ctx, nearest)
	if err != nil {
		return out, err
	}
	rank := func(stream BrowseStream) int {
		if at := slices.Index(followOrder, stream.Protocol); at >= 0 {
			return at
		}
		return len(followOrder)
	}
	slices.SortStableFunc(frame.Streams, func(a, b BrowseStream) int { return rank(a) - rank(b) })
	order := httpSources(frame.Streams)
	for index, stream := range order {
		// 没有密钥时 TLS 拼不出内容，QUIC 则直接报告数据流不存在，都改用下一层。
		follow, err := s.Follow(ctx, stream)
		if errors.Is(err, ErrBrowseStream) || err == nil && len(follow.Segments) == 0 {
			continue
		}
		if err != nil {
			return out, err
		}
		protocol := stream.Protocol
		if protocol == "TLS" || protocol == "TCP" {
			if messages, ok := httpMessages(follow); ok {
				follow, protocol = messages, "HTTP"
			} else if slices.ContainsFunc(order[index+1:], func(next BrowseStream) bool { return next.Protocol == "HTTP" }) {
				continue
			}
		}
		if protocol != "HTTP" {
			follow.Segments = joinSegments(follow.Segments)
		}
		for i := range follow.Segments {
			follow.Segments[i].Time = times[follow.Segments[i].Number]
		}
		out.BrowseFollow, out.Protocol = follow, protocol
		break
	}
	return out, nil
}

// joinSegments 把同一方向上连续的内容合为一段，请求应答式协议中即为一条完整的消息。
func joinSegments(segments []BrowseSegment) []BrowseSegment {
	out := segments[:0]
	for _, segment := range segments {
		if last := len(out) - 1; last >= 0 && out[last].Server == segment.Server {
			out[last].Bytes = append(out[last].Bytes, segment.Bytes...)
			continue
		}
		out = append(out, segment)
	}
	return out
}

// httpSources 让 HTTP/1 先从解密后的 TLS 或 TCP 内容拆分报文，拆不出时依次使用解析器自己的结果和原始内容。
func httpSources(streams []BrowseStream) []BrowseStream {
	if len(streams) == 0 || streams[0].Protocol != "HTTP" {
		return streams
	}
	var carriers, rest []BrowseStream
	for _, stream := range streams {
		if stream.Protocol == "TLS" || stream.Protocol == "TCP" {
			carriers = append(carriers, stream)
		} else {
			rest = append(rest, stream)
		}
	}
	return slices.Concat(carriers, rest, carriers)
}

// decodePorts 把检测引擎的协议标识对应到解析器的端口设置，用于非标准端口上的已知协议。
var decodePorts = map[string]string{
	"http": "http.tcp.port", "http2": "http2.tcp.port", "ssh": "ssh.tcp.port", "ftp": "ftp.tcp.port", "smtp": "smtp.tcp.port", "imap": "imap.tcp.port", "pop3": "pop.tcp.port",
	"telnet": "telnet.tcp.port", "mysql": "mysql.tcp.port", "pgsql": "pgsql.tcp.port", "mssql": "tds.tcp.port", "oracle": "tns.tcp.port", "redis": "resp.tcp.port", "memcached": "memcache.tcp.port",
	"ldap": "ldap.tcp.port", "krb5": "kerberos.tcp.port", "smb": "nbss.tcp.port", "rdp": "tpkt.tcp.port", "rfb": "vnc.tcp.port", "rtsp": "rtsp.tcp.port", "sip": "sip.udp.port", "mqtt": "mqtt.tcp.port",
	"amqp": "amqp.tcp.port", "modbus": "mbtcp.tcp.port", "dnp3": "dnp3.tcp.port", "enip": "enip.tcp.port", "irc": "irc.tcp.port", "xmpp": "xmpp.tcp.port", "kafka": "kafka.tcp.port", "cassandra": "cql.tcp.port",
	"elasticsearch": "elasticsearch.tcp.port", "bgp": "bgp.tcp.port", "diameter": "diameter.tcp.port", "rsync": "rsync.tcp.port", "git": "git.tcp.port", "nfs": "rpc.tcp.port", "dns": "dns.udp.port",
	"snmp": "snmp.udp.port", "ntp": "ntp.udp.port", "dhcp": "dhcp.udp.port", "tftp": "tftp.udp.port", "syslog": "syslog.udp.port", "ike": "isakmp.udp.port", "quic": "quic.udp.port", "coap": "coap.udp.port",
	"openvpn": "openvpn.udp.port", "wireguard": "wg.udp.port", "stun": "stun.udp.port",
}

// DecodeHint 返回让解析器按指定协议处理某个端口的设置名称，协议未知时为空。
func DecodeHint(protocol, transport string) string {
	name := decodePorts[strings.ToLower(protocol)]
	if name == "" {
		return ""
	}
	base := strings.TrimSuffix(strings.TrimSuffix(name, ".tcp.port"), ".udp.port")
	return base + "." + strings.ToLower(transport) + ".port"
}
