package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/store"
	bolt "go.etcd.io/bbolt"
)

type ReplayService struct {
	WAL           *WAL
	Storage       *replay.LocalStorage
	Tasks         *TaskManager
	Engine        *Engine
	RetentionDays int
}

// 未完成导入与待回收记录只用于本地容量核算，不作为可重放样本发布。
type localSample struct {
	replay.Sample
	State string `json:"state,omitempty"`
}

func (s *ReplayService) reserveSample(ctx context.Context, sample replay.Sample) error {
	if sample.Origin != nil && !sample.Origin.Valid() {
		return errors.New("样本来源描述无效")
	}
	return s.WAL.DB.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, err := tx.CreateBucketIfNotExists([]byte("replay_samples"))
		if err != nil {
			return err
		}
		if b.Stats().KeyN >= replay.MaxSamples {
			return replay.ErrQuota
		}
		if b.Get([]byte(sample.ID)) != nil {
			return errors.New("样本身份已存在")
		}
		raw, err := json.Marshal(localSample{Sample: sample, State: "uploading"})
		if err != nil {
			return err
		}
		return b.Put([]byte(sample.ID), raw)
	})
}

func (s *ReplayService) removePendingSample(id string) error {
	return s.WAL.DB.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("replay_samples"))
		if b == nil || b.Get([]byte(id)) == nil {
			return nil
		}
		var sample localSample
		if err := json.Unmarshal(b.Get([]byte(id)), &sample); err != nil {
			return err
		}
		if sample.State != "uploading" {
			return nil
		}
		return b.Delete([]byte(id))
	})
}

func (s *ReplayService) Sample(id string) (replay.Sample, error) {
	var v replay.Sample
	e := s.WAL.DB.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("replay_samples"))
		if b == nil || b.Get([]byte(id)) == nil {
			return errors.New("样本不存在")
		}
		var sample localSample
		if err := json.Unmarshal(b.Get([]byte(id)), &sample); err != nil {
			return err
		}
		if sample.State != "" || sample.SHA256 == "" || sample.Origin != nil && !sample.Origin.Valid() {
			return errors.New("样本未发布")
		}
		v = sample.Sample
		return nil
	})
	if e == nil && !v.ExpiresAt.After(time.Now()) {
		e = errors.New("样本已过期")
	}
	return v, e
}

// maxFilterSnap 是编译工具接受的最大帧长，也是原包归档的捕获长度。
const maxFilterSnap = 262144

type sampleFailure struct {
	status        int
	code, message string
}

// publish 预留名额、写入对象并发布索引；任何一步失败都会回收已写入的内容。
func (s *ReplayService) publish(r *http.Request, name, action string, origin *replay.Origin, body io.Reader, size int64) (replay.Sample, *sampleFailure) {
	now := time.Now().UTC()
	sample := replay.Sample{ID: store.RandomID("sample_"), Name: name, Size: size, CreatedAt: now, ExpiresAt: now.AddDate(0, 0, s.RetentionDays), Origin: origin}
	if err := s.reserveSample(r.Context(), sample); errors.Is(err, replay.ErrQuota) {
		return sample, &sampleFailure{409, "sample_limit", "本地样本数量达到上限，请等待留存清理"}
	} else if err != nil {
		return sample, &sampleFailure{503, "storage_unavailable", "样本名额预留失败"}
	}
	published := false
	defer func() {
		if published {
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		// 对象删除成功后才释放预留，失败记录由后续有界清理重试。
		if s.Storage.Remove(cleanup, replay.Key(s.WAL.TenantID, sample.ID)) == nil {
			_ = s.removePendingSample(sample.ID)
		}
	}()
	var err error
	sample.SHA256, sample.Format, err = s.Storage.Put(r.Context(), replay.Key(s.WAL.TenantID, sample.ID), body, size)
	if err != nil {
		status := 422
		if errors.Is(err, replay.ErrQuota) {
			status = 409
		}
		return sample, &sampleFailure{status, "sample_import_failed", "样本导入失败，请核对文件格式、长度或存储额度"}
	}
	raw, err := json.Marshal(sample)
	if err == nil {
		err = s.WAL.DB.Update(func(tx *bolt.Tx) error {
			if err := r.Context().Err(); err != nil {
				return err
			}
			b := tx.Bucket([]byte("replay_samples"))
			var reserved localSample
			if b == nil || b.Get([]byte(sample.ID)) == nil {
				return errors.New("样本预留已失效")
			}
			if err := json.Unmarshal(b.Get([]byte(sample.ID)), &reserved); err != nil {
				return err
			}
			if reserved.State != "uploading" {
				return errors.New("样本预留已失效")
			}
			if err := b.Put([]byte(sample.ID), raw); err != nil {
				return err
			}
			meta := model.RequestMetadataFrom(r.Context())
			return appendAudit(tx, LocalAudit{Username: httpapi.Principal(r).Username, Action: action, RequestID: httpapi.RequestID(r), SourceIP: meta.SourceIP, UserAgent: meta.UserAgent, CreatedAt: now, ExpiresAt: now.AddDate(0, 0, 180)})
		})
	}
	if err != nil {
		return sample, &sampleFailure{503, "storage_unavailable", "样本索引保存失败"}
	}
	published = true
	return sample, nil
}

// archiveSample 从本机尚未上传完成的归档中取包，生成可重放的样本。
func (s *ReplayService) archiveSample(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ArchiveID string `json:"archive_id"`
		Filter    string `json:"filter"`
	}
	filter := ""
	if err := httpapi.Decode(w, r, &input); err == nil {
		filter = strings.TrimSpace(input.Filter)
	}
	if !contract.ValidID(input.ArchiveID) || len(filter) > 2048 || strings.ContainsAny(filter, "\x00\r\n") {
		httpapi.Fail(w, r, 400, "invalid_request", "请选择归档，过滤条件不超过 2048 字符")
		return
	}
	if s.WAL.packetArchives == nil {
		httpapi.Fail(w, r, 503, "packet_capture_unavailable", "独立原包捕获未启用")
		return
	}
	select {
	case localPacketDownloads <- struct{}{}:
		defer func() { <-localPacketDownloads }()
	default:
		httpapi.Fail(w, r, 429, "packet_download_busy", "本机原包读取额度已满，请稍后重试")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
	program, err := compileCaptureFilter(ctx, s.Engine.Config, filter, maxFilterSnap)
	if errors.Is(err, ErrCaptureFilterCompilerUnavailable) || errors.Is(err, ErrCaptureFilterBudget) {
		httpapi.Fail(w, r, 503, "filter_unavailable", "过滤条件编译工具不可用，请核对 tcpdump 与隔离环境，或留空过滤条件")
		return
	}
	if err != nil {
		httpapi.Fail(w, r, 400, "invalid_filter", "过滤条件无法编译，请使用 BPF 语法，例如 host 192.0.2.1 and port 80")
		return
	}
	spool := s.WAL.packetArchives.Spool
	stored, row, err := spool.OpenStored(input.ArchiveID)
	if err != nil {
		httpapi.Fail(w, r, 409, "packet_not_available", "本机只能选用尚待平台确认的归档，已确认的归档请在平台下载后导入")
		return
	}
	defer stored.Close()
	raw, err := packetarchive.StageSessionSource(ctx, spool.Dir, *row.Manifest, packetarchive.RangeFile(stored))
	if err != nil {
		httpapi.Fail(w, r, 503, "session_source_unconfirmed", "本机原包尚未核验")
		return
	}
	defer os.Remove(raw.Name())
	defer raw.Close()
	output, err := os.CreateTemp(spool.Dir, ".replay-sample-")
	if err != nil {
		httpapi.Fail(w, r, 503, "packet_staging_unavailable", "样本暂存空间异常，请稍后重试")
		return
	}
	defer os.Remove(output.Name())
	defer output.Close()
	if _, err = raw.Seek(0, io.SeekStart); err == nil {
		var extracted replay.Extracted
		if extracted, err = replay.Extract(ctx, raw, program, output); err == nil {
			_, err = output.Seek(0, io.SeekStart)
		}
		if err == nil {
			at := row.Manifest.Capture.StartedAt
			name := fmt.Sprintf("归档 %s %s.pcap", row.Manifest.Capture.Interface, at.UTC().Format("20060102-150405"))
			sample, failure := s.publish(r.WithContext(ctx), name, "replay.sample.archive", nil, output, extracted.Bytes)
			if failure != nil {
				httpapi.Fail(w, r, failure.status, failure.code, failure.message)
				return
			}
			httpapi.JSON(w, 201, map[string]any{"sample": sample, "extracted": extracted})
			return
		}
	}
	if errors.Is(err, replay.ErrNoMatchingPackets) {
		httpapi.Fail(w, r, 422, "no_matching_packets", err.Error())
		return
	}
	httpapi.Fail(w, r, 503, "packet_unconfirmed", "归档读取未完成，请稍后重试")
}

func (s *ReplayService) Register(m *http.ServeMux, auth *httpapi.Auth) {
	m.HandleFunc("GET /api/local/v1/replay/samples", auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
		items := []replay.Sample{}
		e := s.WAL.DB.View(func(tx *bolt.Tx) error {
			b := tx.Bucket([]byte("replay_samples"))
			if b == nil {
				return nil
			}
			cursor := b.Cursor()
			for k, v := cursor.Last(); k != nil; k, v = cursor.Prev() {
				var sample localSample
				if e := json.Unmarshal(v, &sample); e != nil {
					return e
				}
				if sample.State == "" && sample.SHA256 != "" && sample.ExpiresAt.After(time.Now()) {
					items = append(items, sample.Sample)
				}
			}
			return nil
		})
		if e != nil {
			httpapi.Fail(w, r, 503, "storage_unavailable", "样本索引异常，请稍后重试")
			return
		}
		sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.After(items[j].CreatedAt) })
		if len(items) > 200 {
			items = items[:200]
		}
		httpapi.JSON(w, 200, map[string]any{"items": items, "available": s.Engine.ReplayAvailable(), "registered_rules_available": s.Engine.Config.SuricataRulesPath != "", "max_bytes": replay.MaxSampleBytes})
	}))
	importer := func(httpRaw bool) http.HandlerFunc {
		return auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
			now := time.Now().UTC()
			var body io.Reader
			var size int64
			var name string
			var origin *replay.Origin
			var e error
			if httpRaw {
				body, size, name, origin, e = replay.HTTPUpload(w, r, now)
			} else {
				body, size, name, e = replay.UploadBody(w, r)
			}
			if e != nil {
				httpapi.Fail(w, r, 400, "invalid_sample", e.Error())
				return
			}
			sample, failure := s.publish(r, name, "replay.sample.import", origin, body, size)
			if failure != nil {
				httpapi.Fail(w, r, failure.status, failure.code, failure.message)
				return
			}
			httpapi.JSON(w, 201, sample)
		})
	}
	m.HandleFunc("POST /api/local/v1/replay/samples", importer(false))
	m.HandleFunc("POST /api/local/v1/replay/samples/http", importer(true))
	m.HandleFunc("POST /api/local/v1/replay/samples/archive", auth.Require(true, s.archiveSample))
	m.HandleFunc("POST /api/local/v1/replay/tasks", auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			SampleID   string `json:"sample_id"`
			RuleMode   string `json:"rule_mode"`
			Rules      string `json:"rules"`
			AnyNetwork bool   `json:"any_network"`
		}
		if e := httpapi.Decode(w, r, &input); e != nil {
			httpapi.Fail(w, r, 400, "invalid_request", "重放参数无效")
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if len(key) < 8 || len(key) > 128 {
			httpapi.Fail(w, r, 400, "idempotency_key_required", "需要提供 8–128 字符的幂等键")
			return
		}
		if !s.Engine.ReplayAvailable() {
			httpapi.Fail(w, r, 409, "replay_isolation_unavailable", "离线重放引擎或隔离环境未配置")
			return
		}
		sample, e := s.Sample(input.SampleID)
		if e != nil {
			httpapi.Fail(w, r, 404, "not_found", "样本不存在或已过期")
			return
		}
		p := control.Replay{SampleID: sample.ID, SampleSize: sample.Size, SampleSHA256: sample.SHA256, RuleMode: input.RuleMode, Origin: sample.Origin, AnyNetwork: input.AnyNetwork}
		if input.RuleMode == "package" {
			if e = store.ValidateRules(input.Rules); e != nil {
				httpapi.Fail(w, r, 400, "invalid_rules", e.Error())
				return
			}
			p.Package = &control.RulePackage{PackageID: "local_rules", Revision: 1, EngineVersion: contract.MinimumEngineVersion, Text: input.Rules, SHA256: control.Digest([]byte(input.Rules))}
		} else if input.RuleMode != "registered" || input.Rules != "" || s.Engine.Config.SuricataRulesPath == "" {
			httpapi.Fail(w, r, 400, "invalid_rules", "请选择登记规则快照或输入指定规则")
			return
		}
		payload, e := control.ReplayPayload(p)
		if e != nil {
			httpapi.Fail(w, r, 400, "invalid_rules", e.Error())
			return
		}
		// 本地规则只随任务保存，没有平台副本可供按摘要取回。
		if rules := control.TaskRules("rules.replay", payload); rules != nil && rules.Detached() {
			httpapi.Fail(w, r, 400, "invalid_rules", "本地重放的规则不能超过 900 KiB，更大的规则包请从平台下发")
			return
		}
		id, e := s.Tasks.SubmitLocal(payload, key)
		if e != nil {
			httpapi.Fail(w, r, 409, "task_conflict", "重放任务参数冲突或设备执行队列已满")
			return
		}
		httpapi.JSON(w, 202, map[string]string{"id": id})
	}))
}
func (s *ReplayService) Sweep(ctx context.Context) error {
	type candidate struct {
		id  string
		raw []byte
	}
	candidates := []candidate{}
	now := time.Now()
	err := s.WAL.DB.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("replay_samples"))
		if b == nil {
			return nil
		}
		cursor := b.Cursor()
		for k, raw := cursor.First(); k != nil && len(candidates) < 100; k, raw = cursor.Next() {
			if e := ctx.Err(); e != nil {
				return e
			}
			var v localSample
			if e := json.Unmarshal(raw, &v); e != nil {
				return e
			}
			if v.ID != string(k) {
				return errors.New("样本索引身份不一致")
			}
			if v.State == "deleting" || v.ExpiresAt.Add(5*time.Minute).Before(now) || (v.State == "uploading" && v.CreatedAt.Before(now.Add(-time.Hour))) {
				candidates = append(candidates, candidate{id: v.ID, raw: bytes.Clone(raw)})
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// 磁盘操作不持有 WAL 写事务；回收标记在崩溃后可重试，并保留容量核算。
	for _, item := range candidates {
		var marked []byte
		err = s.WAL.DB.Update(func(tx *bolt.Tx) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			b := tx.Bucket([]byte("replay_samples"))
			if !bytes.Equal(b.Get([]byte(item.id)), item.raw) {
				return nil
			}
			var sample localSample
			if err := json.Unmarshal(item.raw, &sample); err != nil {
				return err
			}
			sample.State = "deleting"
			var err error
			marked, err = json.Marshal(sample)
			if err != nil {
				return err
			}
			return b.Put([]byte(item.id), marked)
		})
		if err != nil {
			return err
		}
		if marked == nil {
			continue
		}
		if err = s.Storage.Remove(ctx, replay.Key(s.WAL.TenantID, item.id)); err != nil {
			return err
		}
		if err = s.WAL.DB.Update(func(tx *bolt.Tx) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			b := tx.Bucket([]byte("replay_samples"))
			if !bytes.Equal(b.Get([]byte(item.id)), marked) {
				return nil
			}
			return b.Delete([]byte(item.id))
		}); err != nil {
			return err
		}
	}
	keys := []string{}
	if err = s.WAL.DB.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("replay_samples"))
		if b == nil {
			return nil
		}
		return b.ForEach(func(id, _ []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			keys = append(keys, replay.Key(s.WAL.TenantID, string(id)))
			return nil
		})
	}); err != nil {
		return err
	}
	return s.Storage.PurgeOrphans(ctx, keys)
}
