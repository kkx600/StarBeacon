package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func completeDevelopment(t *testing.T) {
	t.Helper()
	development(t)
	for _, k := range []string{"REPLAY_DIR", "REPLAY_BYTES", "REPLAY_BACKEND", "REPLAY_RETENTION_DAYS", "TASK_RETENTION_DAYS", "REPLAY_S3_ENDPOINT", "REPLAY_S3_BUCKET", "REPLAY_S3_ACCESS_KEY", "REPLAY_S3_SECRET_KEY", "REPLAY_S3_SECURE", "WAL_BYTES", "MCP_ISSUER", "MCP_INTROSPECTION_URL", "MCP_CLIENT_ID", "MCP_CLIENT_SECRET", "STATE_PATH", "CAPTURE_MANAGED", "CAPTURE_SPOOL_BYTES", "CAPTURE_ROTATE_BYTES"} {
		t.Setenv("SB_"+k, "")
	}
	t.Setenv("SB_TRUSTED_PROXY_CIDRS", "")
	t.Setenv("SB_HEARTBEAT_SECONDS", "")
	t.Setenv("SB_MCP_CLIENT_SECRET_FILE", "")
	t.Setenv("SB_TENANT_ID", "tenant_bound")
	t.Setenv("SB_SENSOR_ID", "sensor_bound")
	t.Setenv("SB_REGISTRATION_ID", "reg_bound")
	t.Setenv("SB_LOCAL_PASSWORD", "test-local-password-only")
}

func completeProduction(t *testing.T) {
	t.Helper()
	completeDevelopment(t)
	for k, v := range map[string]string{"MODE": "production", "NATS_REPLICAS": "3", "DATABASE_URL": "postgres://app@db/db?sslmode=verify-full", "NATS_URL": "tls://bus:4222", "REDIS_URL": "rediss://cache:6379", "ES_URL": "https://search:9200", "ES_API_KEY": "test-api-key-only", "ALLOWED_ORIGIN": "https://console.example"} {
		t.Setenv("SB_"+k, v)
	}
}

func TestAgentHeartbeatIntervalConfiguration(t *testing.T) {
	completeDevelopment(t)
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{{"", 10 * time.Second}, {"1", time.Second}, {"4", 4 * time.Second}, {"10", 10 * time.Second}} {
		t.Setenv("SB_HEARTBEAT_SECONDS", tc.value)
		c, err := Load("agent")
		if err != nil || c.HeartbeatInterval != tc.want {
			t.Fatalf("心跳配置 %q 得到 %s，预期 %s，错误 %v", tc.value, c.HeartbeatInterval, tc.want, err)
		}
	}
	for _, raw := range []string{"0", "11", "0.5"} {
		t.Setenv("SB_HEARTBEAT_SECONDS", raw)
		if _, err := Load("agent"); err == nil || !strings.Contains(err.Error(), "SB_HEARTBEAT_SECONDS") {
			t.Fatalf("未拒绝无效心跳周期 %q", raw)
		}
	}
}

func TestResponseScriptBwrapPathConfiguration(t *testing.T) {
	completeDevelopment(t)
	t.Setenv("SB_RESPONSE_SCRIPT_BWRAP", "bin/bwrap")
	if _, err := Load("agent"); err == nil || !strings.Contains(err.Error(), "SB_RESPONSE_SCRIPT_BWRAP") {
		t.Fatal("采集器未拒绝 bwrap 相对路径", err)
	}
	for _, value := range []string{"", "/opt/starbeacon/bin/bwrap"} {
		t.Setenv("SB_RESPONSE_SCRIPT_BWRAP", value)
		c, err := Load("agent")
		if err != nil || c.ResponseScriptBwrap != value {
			t.Fatal("未保留 bwrap 部署配置", c.ResponseScriptBwrap, err)
		}
	}
}

func TestPacketSegmentsAndColdBackendConfiguration(t *testing.T) {
	for _, row := range []struct {
		bytes, rotate, spool string
		size                 int64
		valid                bool
	}{
		{"16MiB", "1", "1GiB", 16 << 20, true},
		{"256MiB", "60", "", 256 << 20, true},
		{"1GiB", "", "", 1 << 30, true},
		{"4GiB", "1800", "13GiB", 4 << 30, true},
		{"4GiB", "300", "12GiB", 0, false},
		{"5GiB", "300", "", 0, false},
		{"255MiB", "300", "", 0, false},
		{"256MiB", "59", "", 0, false},
		{"256MiB", "1801", "", 0, false},
	} {
		t.Run(row.bytes+"/"+row.rotate+"/"+row.spool, func(t *testing.T) {
			completeDevelopment(t)
			t.Setenv("SB_PACKET_SEGMENT_BYTES", row.bytes)
			t.Setenv("SB_PACKET_ROTATE_SECONDS", row.rotate)
			t.Setenv("SB_PACKET_SPOOL_BYTES", row.spool)
			c, err := Load("agent")
			if (err == nil) != row.valid {
				t.Fatal("封段大小、时间或暂存额度判定不一致", err)
			}
			if row.valid && (c.PacketSegmentBytes != row.size || row.rotate == "" && c.PacketRotateInterval != 5*time.Minute) {
				t.Fatal("封段大小或默认时间不一致")
			}
		})
	}
	completeDevelopment(t)
	root := t.TempDir()
	t.Setenv("SB_PACKET_DIR", root)
	t.Setenv("SB_PACKET_COLD_DIR", filepath.Join(root, "objects"))
	if _, err := Load("platform"); err == nil {
		t.Fatal("冷层与温层使用了同一个对象目录")
	}
	t.Setenv("SB_PACKET_COLD_DIR", filepath.Join(root, "cold"))
	if _, err := Load("platform"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SB_PACKET_COLD_DIR", "")
	for key, value := range map[string]string{
		"PACKET_BACKEND": "s3", "REPLAY_S3_ENDPOINT": "s3.example:9000", "REPLAY_S3_BUCKET": "warm-fixture",
		"REPLAY_S3_ACCESS_KEY": "fixture-access", "REPLAY_S3_SECRET_KEY": "fixture-secret",
		"PACKET_COLD_BUCKET": "cold-fixture", "PACKET_COLD_STORAGE_CLASS": "GLACIER_IR",
	} {
		t.Setenv("SB_"+key, value)
	}
	if c, err := Load("platform"); err != nil || c.PacketColdBucket != "cold-fixture" {
		t.Fatal("可即时读取的独立版本桶未被接受", err)
	}
	t.Setenv("SB_PACKET_COLD_BUCKET", "warm-fixture")
	if _, err := Load("platform"); err == nil {
		t.Fatal("冷层与温层使用了同一个桶")
	}
	t.Setenv("SB_PACKET_COLD_BUCKET", "")
	if _, err := Load("platform"); err == nil {
		t.Fatal("冷存储类别缺少桶仍通过")
	}
	t.Setenv("SB_PACKET_COLD_BUCKET", "cold-fixture")
	t.Setenv("SB_PACKET_COLD_STORAGE_CLASS", "DEEP_ARCHIVE")
	if _, err := Load("platform"); err == nil {
		t.Fatal("需要恢复的介质被误认为可即时读取")
	}
}

func TestRoleDefaultsAndConfigurationFailureBoundaries(t *testing.T) {
	for _, role := range []string{"platform", "ingest", "worker", "agent"} {
		t.Run(role, func(t *testing.T) {
			completeDevelopment(t)
			c, err := Load(role)
			if err != nil {
				t.Fatal(err)
			}
			if c.TaskRetentionDays != 180 || c.ReplayRetentionDays != 180 || c.HeartbeatInterval.Seconds() != 10 || c.ReplayBytes != 1073741824 {
				t.Fatal("默认保留期、容量或心跳错误", c)
			}
			if role == "agent" && c.CookieName != "starbeacon_collector_session" {
				t.Fatal("采集器会话未隔离")
			}
			completeProduction(t)
			c, err = Load(role)
			if err != nil {
				t.Fatal(err)
			}
			if !filepath.IsAbs(c.ReplayDir) {
				t.Fatal("生产存储目录不是绝对路径")
			}
		})
	}
	cases := []struct {
		name, role, key, value, message string
		production                      bool
	}{
		{"unknown_role", "collector", "", "", "运行角色", false},
		{"unknown_mode", "platform", "MODE", "test", "SB_MODE", false},
		{"replay_capacity", "agent", "REPLAY_BYTES", "invalid", "SB_REPLAY_BYTES", false},
		{"replay_capacity_small", "agent", "REPLAY_BYTES", "1024", "SB_REPLAY_BYTES", false},
		{"capture_managed_invalid", "agent", "CAPTURE_MANAGED", "yes", "SB_CAPTURE_MANAGED", false},
		{"capture_spool_small", "agent", "CAPTURE_SPOOL_BYTES", "1024", "采集缓冲额度", false},
		{"capture_spool_invalid", "agent", "CAPTURE_SPOOL_BYTES", "invalid", "采集缓冲额度", false},
		{"capture_rotate_small", "agent", "CAPTURE_ROTATE_BYTES", "1024", "轮转阈值", false},
		{"capture_rotate_invalid", "agent", "CAPTURE_ROTATE_BYTES", "invalid", "轮转阈值", false},
		{"capture_rotate_large", "agent", "CAPTURE_ROTATE_BYTES", "1073741824", "轮转阈值", false},
		{"retention_zero", "agent", "REPLAY_RETENTION_DAYS", "0", "保留期", false},
		{"retention_large", "platform", "REPLAY_RETENTION_DAYS", "3651", "保留期", false},
		{"retention_invalid", "platform", "REPLAY_RETENTION_DAYS", "invalid", "保留期", false},
		{"task_retention_zero", "agent", "TASK_RETENTION_DAYS", "0", "任务保留期", false},
		{"task_retention_large", "agent", "TASK_RETENTION_DAYS", "3651", "任务保留期", false},
		{"task_retention_invalid", "agent", "TASK_RETENTION_DAYS", "invalid", "任务保留期", false},
		{"backend_unknown", "platform", "REPLAY_BACKEND", "zip", "存储类型", false},
		{"s3_incomplete", "platform", "REPLAY_BACKEND", "s3", "S3", false},
		{"wal_capacity", "agent", "WAL_BYTES", "-1", "SB_WAL_BYTES", false},
		{"stream_capacity", "ingest", "STREAM_BYTES", "1024", "SB_STREAM_BYTES", false},
		{"replica_invalid", "worker", "NATS_REPLICAS", "6", "SB_NATS_REPLICAS", false},
		{"missing_database", "platform", "DATABASE_URL", "", "DATABASE_URL", false},
		{"missing_nats", "ingest", "NATS_URL", "", "NATS_URL", false},
		{"missing_es", "worker", "ES_URL", "", "ES_URL", false},
		{"missing_redis", "platform", "REDIS_URL", "", "Redis", false},
		{"missing_ca", "agent", "TLS_CA", "", "mTLS", false},
		{"missing_identity", "agent", "SENSOR_ID", "", "身份", false},
		{"password_short", "agent", "LOCAL_PASSWORD", "short", "密码", false},
		{"password_long", "agent", "LOCAL_PASSWORD", strings.Repeat("a", 73), "密码", false},
		{"missing_origin", "agent", "ALLOWED_ORIGIN", "", "Origin", false},
		{"invalid_listener", "platform", "HTTP_ADDR", "127.0.0.1", "监听地址", false},
		{"unsafe_trusted_proxy", "platform", "TRUSTED_PROXY_CIDRS", "0.0.0.0/0", "可信代理", false},
		{"relative_replay", "agent", "REPLAY_DIR", "relative", "绝对路径", true},
		{"filesystem_production", "platform", "REPLAY_BACKEND", "filesystem", "S3", true},
		{"too_few_replicas", "worker", "NATS_REPLICAS", "1", "副本", true},
		{"plaintext_es", "platform", "ES_URL", "http://search:9200", "TLS", true},
		{"plaintext_pg", "platform", "DATABASE_URL", "postgres://app@db/db?sslmode=require", "verify-full", true},
		{"missing_es_key", "platform", "ES_API_KEY", "", "API Key", true},
		{"worker_certificate", "worker", "TLS_KEY", "", "证书和私钥", true},
		{"partial_mcp", "platform", "MCP_ISSUER", "https://idp.example", "MCP", false},
		{"index_period_invalid", "worker", "ES_INDEX_PERIOD", "year", "索引布局", false},
		{"index_period_unknown_stream", "ingest", "ES_INDEX_PERIOD", "files=day", "索引布局", false},
		{"index_shards_invalid", "ingest", "ES_INDEX_SHARDS", "0", "索引布局", false},
		{"index_replicas_invalid", "platform", "ES_REPLICAS", "x", "SB_ES_REPLICAS", false},
		{"index_replicas_large", "platform", "ES_REPLICAS", "6", "索引布局", false},
		{"index_concurrency_zero", "worker", "INDEX_CONCURRENCY", "0", "SB_INDEX_CONCURRENCY", false},
		{"index_concurrency_large", "worker", "INDEX_CONCURRENCY", "129", "SB_INDEX_CONCURRENCY", false},
		{"database_connections_small", "ingest", "DATABASE_CONNECTIONS", "3", "SB_DATABASE_CONNECTIONS", false},
		{"database_connections_invalid", "platform", "DATABASE_CONNECTIONS", "x", "SB_DATABASE_CONNECTIONS", false},
		{"packet_free_percent", "platform", "PACKET_FREE_SPACE", "60%", "SB_PACKET_FREE_SPACE", false},
		{"packet_free_invalid", "platform", "PACKET_FREE_SPACE", "lots", "SB_PACKET_FREE_SPACE", false},
		{"packet_pool_small", "platform", "PACKET_POOL_BYTES", "1MiB", "SB_PACKET_POOL_BYTES", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.production {
				completeProduction(t)
			} else {
				completeDevelopment(t)
			}
			if tc.key != "" {
				t.Setenv("SB_"+tc.key, tc.value)
			}
			if _, err := Load(tc.role); err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("无效配置未按预期拒绝：%v", err)
			}
		})
	}
	t.Run("complete_s3_and_mcp", func(t *testing.T) {
		completeProduction(t)
		for k, v := range map[string]string{"REPLAY_BACKEND": "s3", "REPLAY_S3_ENDPOINT": "objects.example", "REPLAY_S3_BUCKET": "samples", "REPLAY_S3_ACCESS_KEY": "access-only", "REPLAY_S3_SECRET_KEY": "secret-only", "MCP_ISSUER": "https://idp.example", "MCP_INTROSPECTION_URL": "https://idp.example/introspect", "MCP_CLIENT_ID": "resource", "MCP_CLIENT_SECRET": "test-client-secret-only"} {
			t.Setenv("SB_"+k, v)
		}
		if _, err := Load("platform"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SB_REPLAY_S3_SECURE", "false")
		if _, err := Load("platform"); err == nil {
			t.Fatal("生产 S3 未启用 TLS 仍启动")
		}
	})
}

func TestSharedStorageDefaultsAndOverrides(t *testing.T) {
	completeDevelopment(t)
	c, err := Load("worker")
	if err != nil {
		t.Fatal(err)
	}
	if c.ESIndex.Replicas != 0 || c.ESIndex.For("alerts").Period != "week" || c.ESIndex.For("context").Period != "day" || c.PacketFreePercent != 5 || c.PacketFreeBytes != 0 || c.PacketPoolBytes != 0 {
		t.Fatalf("开发默认布局或原包回收阈值错误：%+v %d %d %d", c.ESIndex, c.PacketFreePercent, c.PacketFreeBytes, c.PacketPoolBytes)
	}
	t.Setenv("SB_ES_INDEX_PERIOD", "alerts=day")
	t.Setenv("SB_ES_INDEX_SHARDS", "context=6")
	t.Setenv("SB_PACKET_FREE_SPACE", "200GiB")
	t.Setenv("SB_PACKET_POOL_BYTES", "2TiB")
	if c, err = Load("platform"); err != nil {
		t.Fatal(err)
	}
	if c.ESIndex.For("alerts").Period != "day" || c.ESIndex.For("context").Shards != 6 || c.PacketFreeBytes != 200<<30 || c.PacketFreePercent != 0 || c.PacketPoolBytes != 2<<40 {
		t.Fatalf("显式配置未生效：%+v %d %d", c.ESIndex, c.PacketFreeBytes, c.PacketPoolBytes)
	}
	t.Setenv("SB_PACKET_FREE_SPACE", "0")
	if c, err = Load("platform"); err != nil || c.PacketFreeBytes != 0 || c.PacketFreePercent != 0 {
		t.Fatal("0 未关闭空间回收", err)
	}
	completeProduction(t)
	for k, v := range map[string]string{"REPLAY_BACKEND": "s3", "REPLAY_S3_ENDPOINT": "objects.example", "REPLAY_S3_BUCKET": "samples", "REPLAY_S3_ACCESS_KEY": "access-only", "REPLAY_S3_SECRET_KEY": "secret-only", "PACKET_BACKEND": "filesystem", "PACKET_DIR": "/var/lib/starbeacon/packets"} {
		t.Setenv("SB_"+k, v)
	}
	if c, err = Load("platform"); err != nil {
		t.Fatal("私有化生产部署应允许使用本机或挂载磁盘保存原包", err)
	}
	if c.ESIndex.Replicas != 1 || c.PacketBackend != "filesystem" {
		t.Fatalf("生产默认副本或原包后端错误：%+v %s", c.ESIndex, c.PacketBackend)
	}
}
