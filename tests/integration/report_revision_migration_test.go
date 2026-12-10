//go:build integration

package integration

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/migrations"
	"github.com/pressly/goose/v3"
)

func TestReportRevisionMigrationResumesOnlyPublishedIncompleteReports(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	db, err := sql.Open("pgx", f.OwnerDSN)
	require(t, err)
	defer db.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	require(t, err)
	_, err = provider.DownTo(ctx, 104)
	require(t, err)
	start := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	tenants := []string{store.RandomID("it_report_"), store.RandomID("it_report_")}
	for _, tenant := range tenants {
		require(t, admin.Bootstrap(ctx, f.Owner, tenant, "旧报告夹具", tenant, store.Token(), "admin"))
		owner, _, err := f.Runtime.Password(ctx, tenant)
		require(t, err)
		for i, tc := range []struct {
			id, segments, state string
			expired             bool
		}{
			{"legacy", `[{}]`, "published", false},
			{"mixed", `[{"alert_progress":{"state":"complete"}},{"alert_progress":{"state":"pending"}}]`, "published", false},
			{"full", `[{"alert_progress":{"state":"complete"}}]`, "published", false},
			{"empty", `null`, "published", false},
			{"expired", `[{}]`, "published", true},
			{"unpublished", `[{}]`, "approved", false},
		} {
			expires := start.Add(48 * time.Hour)
			if tc.expired {
				expires = start
			}
			_, err := f.Owner.Pool.Exec(ctx, `INSERT INTO analysis_jobs(tenant_id,id,created_by,kind,revision,period_start,period_end,
			 request,request_hash,idempotency_key_hash,template,evidence,prompt_hash,state,expires_at)
			 VALUES($1,$2,$3,'topic',$4,$5,$6,jsonb_build_object('kind','topic','title','历史','window',
			 jsonb_build_object('start',$5::timestamptz,'end',$6::timestamptz)),$2,$2,'analysis.v1',jsonb_build_object('segments',$7::jsonb),'','succeeded',$8)`,
				tenant, tc.id, owner.ID, i+1, start, start.Add(time.Hour), tc.segments, expires)
			require(t, err)
			_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO report_publications(tenant_id,report_id,state,revision,updated_by,published_at)
			 VALUES($1,$2,$3,3,$4,CASE WHEN $3='published' THEN now() END)`, tenant, tc.id, tc.state, owner.ID)
			require(t, err)
		}
	}
	_, err = provider.Up(ctx)
	require(t, err)
	for _, tenant := range tenants {
		for _, id := range []string{"legacy", "mixed"} {
			check, err := f.Runtime.ClaimReportRevision(ctx, tenant)
			require(t, err)
			if check.ReportID != id || check.Owner.TenantID != tenant || check.Request.Title != "历史" {
				t.Fatal("旧报告补算顺序、租户或统计期错误", check.ReportID)
			}
		}
		if _, err := f.Runtime.ClaimReportRevision(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("迁移把已完整、未发布、无分段或已到期的报告加入补算", err)
		}
	}
}
