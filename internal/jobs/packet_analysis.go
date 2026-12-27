package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/store"
)

type PacketAnalysisWorker struct {
	river.WorkerDefaults[packetanalysis.Args]
	DB      *store.Postgres
	Parser  packetanalysis.Parser
	Objects packetarchive.ObjectStorage
	Cold    packetarchive.ObjectStorage
	Samples replay.Storage
	Staging string
}

func (*PacketAnalysisWorker) Timeout(*river.Job[packetanalysis.Args]) time.Duration {
	return store.PacketAnalysisWorkerTimeout
}

func (w *PacketAnalysisWorker) Work(ctx context.Context, job *river.Job[packetanalysis.Args]) error {
	lease, err := w.DB.StartPacketAnalysis(ctx, job.Args, job.ID, job.Attempt)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, packetanalysis.ErrJobInput) {
		return river.JobCancel(errors.New("数据包分析任务已无执行资格"))
	}
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	code, err := w.build(ctx, lease)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if code == "" {
		return err
	}
	return w.DB.FailPacketAnalysis(ctx, lease, code)
}

func (w *PacketAnalysisWorker) build(ctx context.Context, lease store.PacketAnalysisLease) (string, error) {
	if w.Parser == nil || w.Objects == nil || w.Staging == "" {
		return "isolation_unavailable", nil
	}
	release, err := packetarchive.ReserveStaging(w.Staging, lease.Source.RawBytes+packetanalysis.MaxRowBytes+packetanalysis.MaxCaptureBytes+packetanalysis.MaxExportMapBytes+packetanalysis.MaxArtifactBytes)
	if err != nil {
		return "staging_unavailable", nil
	}
	defer release()
	stage, cancel := context.WithTimeout(ctx, packetarchive.MaxTransferTimeout)
	input, err := w.stage(stage, lease)
	cancel()
	if err != nil {
		return "source_unavailable", nil
	}
	defer input.Close()
	defer os.Remove(input.Name())
	run, stop := context.WithCancel(ctx)
	defer stop()
	checks := make(chan error, 1)
	go w.watchAuthorization(run, stop, lease, checks)
	out, err := packetanalysis.BuildResult(run, w.Staging, input, lease.Source, lease.Input, w.Parser)
	if out != nil {
		defer out.Close()
	}
	stop()
	checkErr := <-checks
	if checkErr != nil {
		return "authorization_changed", nil
	}
	if err != nil {
		switch {
		case errors.Is(err, packetanalysis.ErrOutputLimit):
			return "output_limit", nil
		case errors.Is(err, packetanalysis.ErrCapture):
			return "frame_mapping_failed", nil
		case errors.Is(err, context.DeadlineExceeded):
			return "analysis_timeout", nil
		default:
			return "analysis_failed", nil
		}
	}
	if err := w.DB.PreparePacketAnalysisArtifact(ctx, lease, out.Artifact); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "authorization_changed", nil
		}
		return "", err
	}
	if _, err := out.ZIP.Seek(0, io.SeekStart); err != nil {
		return "artifact_unavailable", nil
	}
	key := packetarchive.AnalysisObjectKey(lease.Actor.TenantID, lease.ID, out.Artifact.SHA256)
	out.Artifact.Version, err = w.Objects.Put(ctx, key, out.ZIP, out.Artifact.Bytes, out.Artifact.SHA256)
	if err != nil {
		return "", errors.New("数据包分析制品保存未完成")
	}
	if _, err := out.Rows.Seek(0, io.SeekStart); err != nil {
		return "artifact_unavailable", nil
	}
	err = w.DB.FinishPacketAnalysis(ctx, lease, out)
	if errors.Is(err, pgx.ErrNoRows) {
		return "authorization_changed", nil
	}
	return "", err
}

func (w *PacketAnalysisWorker) watchAuthorization(ctx context.Context, stop context.CancelFunc, lease store.PacketAnalysisLease, result chan<- error) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			result <- nil
			return
		case <-ticker.C:
			check, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := w.DB.CheckPacketAnalysisLease(check, lease)
			cancel()
			if err != nil && ctx.Err() == nil {
				result <- err
				stop()
				return
			}
		}
	}
}

func (w *PacketAnalysisWorker) stage(ctx context.Context, lease store.PacketAnalysisLease) (file *os.File, err error) {
	file, err = os.CreateTemp(w.Staging, ".packet-analysis-input-")
	if err != nil {
		return nil, err
	}
	staged := file
	defer func() {
		if err != nil {
			_ = staged.Close()
			_ = os.Remove(staged.Name())
		}
	}()
	err = w.DB.WithPacketAnalysisSource(ctx, lease, func(row store.PacketArchive, sample replay.Sample) error {
		if row.ID != "" {
			object := row.ReadObject()
			if err := packetarchive.ReadRange(ctx, file, object.Source(w.Objects, w.Cold), object.Encoding, 0, lease.Source.RawBytes); err != nil {
				return err
			}
			return packetarchive.ValidateManifestRawFile(ctx, file, row.Manifest)
		}
		if w.Samples == nil {
			return packetanalysis.ErrCapture
		}
		reader, err := w.Samples.Open(ctx, replay.Key(lease.Actor.TenantID, sample.ID))
		if err != nil {
			return err
		}
		defer reader.Close()
		hash := sha256.New()
		n, err := io.Copy(io.MultiWriter(file, hash), &io.LimitedReader{R: reader, N: sample.Size + 1})
		if err != nil || n != sample.Size || hex.EncodeToString(hash.Sum(nil)) != lease.Source.RawSHA256 {
			return packetanalysis.ErrCapture
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// 父目录保持私有。用户命名空间只以只读绑定看到本次任务的单个文件。
	if err = file.Chmod(0444); err != nil {
		return nil, err
	}
	return file, nil
}
