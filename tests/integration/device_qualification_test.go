//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/kkx600/StarBeacon/internal/control"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
	"github.com/kkx600/StarBeacon/internal/store"
)

// qualifyDevice 登记两天前一次已经生效并回读到解除的处置，设备因此具备自动处置资格。
// 记录已过保留期、等待清理，不出现在任务列表中。
func qualifyDevice(t *testing.T, owner *store.Postgres, tenant, sensor, connector, config, kind string) {
	t.Helper()
	id := store.RandomID("qualified_")
	deviceTask(t, owner, tenant, sensor, connector, config, kind, id, "succeeded", "active", id)
	read := "response.read"
	if kind == responseapi.IsolateKind {
		read = responseapi.IsolationReadKind
	}
	deviceTask(t, owner, tenant, sensor, connector, config, read, id+"r", "succeeded", "expired", id)
}

func deviceTask(t *testing.T, owner *store.Postgres, tenant, sensor, connector, config, kind, id, state, observed, lease string) {
	t.Helper()
	command, err := json.Marshal(map[string]any{"payload": map[string]string{"connector_id": connector, "config_sha256": config, "target_ip": "192.0.2.250"}})
	if err != nil {
		t.Fatal(err)
	}
	receipt := map[string]any{"result": map[string]any{"observation": map[string]string{"state": observed, "lease_id": lease, "owner_sha256": control.Digest([]byte(lease))}}}
	if _, err := owner.Pool.Exec(context.Background(), `INSERT INTO sensor_tasks(tenant_id,id,sensor_id,registration_id,kind,state,idempotency_key,request_sha256,command,signature,command_sha256,
		receipt,created_by,created_at,updated_at,expires_at,retain_until,delivery_count)
		SELECT s.tenant_id,$3,s.id,s.registration_id,$4,$5,$3,$6,$7,''::bytea,$6,$8,'fixture',now()-interval '2 days',now()-interval '2 days',now()-interval '1 day',now()-interval '1 minute',1
		FROM sensors s WHERE s.tenant_id=$1 AND s.id=$2`, tenant, sensor, id, kind, state, control.Digest(command), command, receipt); err != nil {
		t.Fatal(err)
	}
}
