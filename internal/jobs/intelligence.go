package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/searchsnapshot"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/riverqueue/river"
)

type IntelligenceSource interface {
	ScanIntelligenceEvents(context.Context, string, intelligence.HistoryInput, func(context.Context) error, func([]model.Alert) error) (int, error)
}

type IntelligenceWorker struct {
	river.WorkerDefaults[intelligence.Args]
	DB     *store.Postgres
	Source IntelligenceSource
}

func (w *IntelligenceWorker) Work(ctx context.Context, job *river.Job[intelligence.Args]) error {
	lease, err := w.DB.StartIntelHistory(ctx, job.Args, job.ID, job.Attempt)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, intelligence.ErrInput) {
		return river.JobCancel(errors.New("回溯任务的身份或执行资格无效"))
	}
	if err != nil {
		return err
	}
	retentionDays, err := w.DB.IntelHistoryRetentionDays(ctx, lease)
	if err != nil && !errors.Is(err, model.ErrUnauthenticated) {
		return err
	}
	var count int
	var found []intelligence.HitCandidate
	coverage := map[string]int{"ip": 0, "domain": 0, "url": 0, "file_hash": 0, "no_fields": 0, "missing_original": 0}
	code, success := "", false
	switch {
	case errors.Is(err, model.ErrUnauthenticated):
		code = "permissions_changed"
	case w.Source == nil:
		code = "scan_unavailable"
	case lease.Input.End.Before(time.Now().UTC().AddDate(0, 0, -3681)):
		code = "outside_retention"
	default:
		count, err = w.Source.ScanIntelligenceEvents(ctx, lease.Actor.TenantID, lease.Input, func(scan context.Context) error {
			return w.DB.CheckIntelHistory(scan, lease)
		}, func(docs []model.Alert) error {
			observed := make([][]intelligence.Observed, len(docs))
			for i, doc := range docs {
				if doc.ObservedAt.IsZero() || !assessment.ValidDigest(doc.RawSHA256) {
					return intelligence.ErrInput
				}
				observed[i] = intelligence.Observations(doc)
				addIntelligenceCoverage(coverage, observed[i], doc.Event.Original == "")
			}
			matcher, err := w.DB.IntelHistoryCandidates(ctx, lease, docs, observed)
			if err != nil {
				return err
			}
			for i, doc := range docs {
				matched, truncated := matcher.Match(doc, lease.Input.Dataset, observed[i], nil)
				if truncated || len(matched)+len(found) > intelligence.MaxHistoryHits {
					return intelligence.ErrLimit
				}
				found = append(found, matched...)
			}
			return nil
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch {
		case errors.Is(err, model.ErrUnauthenticated):
			code = "permissions_changed"
		case errors.Is(err, searchsnapshot.ErrLimit):
			code = "scan_limit"
		case errors.Is(err, intelligence.ErrLimit):
			code = "hit_limit"
		case err != nil:
			code = "index_gap"
		default:
			success = true
			if lease.Input.Start.Before(time.Now().UTC().AddDate(0, 0, -retentionDays)) {
				code = "retention_gap_possible"
			} else if count == 0 {
				code = "no_indexed_events"
			} else if coverage["missing_original"] > 0 || coverage["no_fields"] > 0 {
				code = "field_gap"
			}
		}
	}
	finish, stop := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer stop()
	return w.DB.FinishIntelHistory(finish, lease, count, found, coverage, code, success)
}

func addIntelligenceCoverage(report map[string]int, values []intelligence.Observed, noOriginal bool) {
	if noOriginal {
		report["missing_original"]++
	}
	if len(values) == 0 {
		report["no_fields"]++
	}
	seen := map[string]bool{}
	for _, o := range values {
		kind := o.Kind
		if kind == "md5" || kind == "sha1" || kind == "sha256" {
			kind = "file_hash"
		}
		if !seen[kind] {
			report[kind]++
			seen[kind] = true
		}
	}
}
