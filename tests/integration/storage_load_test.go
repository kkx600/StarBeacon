//go:build integration && soak

package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/minio/minio-go/v7"
)

func loadObjects(t *testing.T, bucket string) *packetarchive.S3Objects {
	t.Helper()
	objects, err := packetarchive.NewS3Objects(os.Getenv("SB_EVAL_S3_ENDPOINT"), os.Getenv("SB_EVAL_S3_USER"), os.Getenv("SB_EVAL_S3_PASSWORD"), bucket, os.Getenv("SB_EVAL_S3_PLAINTEXT") == "")
	require(t, err)
	ctx := t.Context()
	if found, err := objects.Client.BucketExists(ctx, bucket); err != nil {
		t.Fatal(err)
	} else if !found {
		require(t, objects.Client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{ObjectLocking: true}))
	}
	require(t, objects.Client.EnableVersioning(ctx, bucket))
	return objects
}

func loadKey(raw []byte) string {
	return "pcap/tenant_load/sensor_load/registration_load/" + store.RandomID("packet_") + "/" + packetarchive.Digest(raw)
}

// loadBody 生成互不相同且不能再压缩的内容。
func loadBody(size int) []byte {
	raw := make([]byte, size)
	_, _ = rand.Read(raw)
	return raw
}

// TestStorageConformance 核对平台依赖的对象存储行为：条件写入、指定版本读取与删除、范围读取、合规保留和依法保全。
func TestStorageConformance(t *testing.T) {
	objects := loadObjects(t, "sb-load-check")
	ctx := t.Context()
	raw := loadBody(3 << 20)
	key, digest := loadKey(raw), packetarchive.Digest(raw)
	version, err := objects.Put(ctx, key, bytes.NewReader(raw), int64(len(raw)), digest)
	require(t, err)
	if again, err := objects.Put(ctx, key, bytes.NewReader(raw), int64(len(raw)), digest); err != nil || again != version {
		t.Error("相同内容重复写入产生了新版本", again, version, err)
	}
	options := minio.PutObjectOptions{DisableMultipart: true}
	options.SetMatchETagExcept("*")
	if _, err := objects.Client.PutObject(ctx, objects.Bucket, key, bytes.NewReader(raw), int64(len(raw)), options); minio.ToErrorResponse(err).Code != "PreconditionFailed" {
		t.Error("已有对象时条件写入没有被拒绝", err)
	}
	// 并发写同一对象，只能有一个版本。
	other := loadBody(1 << 20)
	same, sum := loadKey(other), packetarchive.Digest(other)
	versions := make(chan string, 8)
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			v, err := objects.Put(ctx, same, bytes.NewReader(other), int64(len(other)), sum)
			if err != nil {
				t.Error("并发写入同一对象失败", err)
			}
			versions <- v
		})
	}
	group.Wait()
	close(versions)
	distinct := map[string]bool{}
	for v := range versions {
		distinct[v] = true
	}
	if len(distinct) != 1 {
		t.Error("并发写入产生了多个版本", distinct)
	}
	for _, part := range [][2]int64{{0, 1}, {1<<20 - 7, 100}, {int64(len(raw)) - 5, 5}} {
		body, err := objects.Range(ctx, key, version, part[0], part[1])
		require(t, err)
		got, err := io.ReadAll(body)
		require(t, errors.Join(err, body.Close()))
		if !bytes.Equal(got, raw[part[0]:part[0]+part[1]]) {
			t.Error("范围读取内容不符", part)
		}
	}
	audit := &packetarchive.AuditObjects{ObjectStorage: objects}
	until := time.Now().Add(20 * time.Second).UTC()
	locked := loadBody(4096)
	lockedKey := "audit/tenant_load/" + store.RandomID("audit_") + "/" + packetarchive.Digest(locked)
	kept, err := audit.PutArchive(ctx, lockedKey, bytes.NewReader(locked), int64(len(locked)), packetarchive.Digest(locked), until)
	require(t, err)
	remove := func(bypass bool) error {
		return objects.Client.RemoveObject(ctx, objects.Bucket, lockedKey, minio.RemoveObjectOptions{VersionID: kept, GovernanceBypass: bypass})
	}
	if remove(false) == nil || remove(true) == nil {
		t.Error("保留期内的审计归档可以删除")
	}
	mode, shorter := minio.Compliance, time.Now().Add(time.Second)
	if objects.Client.PutObjectRetention(ctx, objects.Bucket, lockedKey, minio.PutObjectRetentionOptions{VersionID: kept, Mode: &mode, RetainUntilDate: &shorter, GovernanceBypass: true}) == nil {
		t.Error("合规保留期可以缩短")
	}
	require(t, audit.SetArchiveHold(ctx, lockedKey, kept, true))
	time.Sleep(time.Until(until) + 2*time.Second)
	if remove(false) == nil {
		t.Error("依法保全期间可以删除")
	}
	require(t, audit.SetArchiveHold(ctx, lockedKey, kept, false))
	if err := remove(false); err != nil {
		t.Error("到期并解除保全后仍不能删除", err)
	}
	require(t, objects.Remove(ctx, key, version))
	if _, found, err := objects.Locate(ctx, key, int64(len(raw)), digest); found || err != nil {
		t.Error("删除指定版本后仍能找到对象", err)
	}
	require(t, objects.Remove(ctx, key, version))
	for item := range objects.Client.ListObjects(ctx, objects.Bucket, minio.ListObjectsOptions{Recursive: true, WithVersions: true}) {
		require(t, item.Err)
		if item.Key == key {
			t.Error("删除后留下了版本或删除标记", item.VersionID, item.IsDeleteMarker)
		}
	}
	fmt.Println("行为核对结束")
}

// TestStorageLoad 用平台归档的写入流程和读取方式测量对象存储。写入包含存在检查、版本检查和写后读回核对。
func TestStorageLoad(t *testing.T) {
	objects := loadObjects(t, "sb-load-speed")
	ctx := t.Context()
	type stored struct {
		key, version string
		size         int64
	}
	percentile := func(took []time.Duration, p int) float64 {
		slices.Sort(took)
		return float64(took[min(len(took)-1, len(took)*p/100)].Microseconds()) / 1000
	}
	run := func(workers, count int, action func(worker, number int) error) ([]time.Duration, time.Duration) {
		took := make([]time.Duration, count)
		numbers := make(chan int)
		var group sync.WaitGroup
		began := time.Now()
		for worker := range workers {
			group.Go(func() {
				for number := range numbers {
					start := time.Now()
					if err := action(worker, number); err != nil {
						t.Error(err)
					}
					took[number] = time.Since(start)
				}
			})
		}
		for number := range count {
			numbers <- number
		}
		close(numbers)
		group.Wait()
		return took, time.Since(began)
	}
	total := soakSetting("STORAGE_MIB", 4096)
	for _, c := range []struct {
		name          string
		size, workers int
		count         int
	}{
		{"取证小文件 16 KiB", 16 << 10, 8, 4000}, {"分析结果 1 MiB", 1 << 20, 8, 1000}, {"原包段 64 MiB", 64 << 20, 1, total / 4 / 64}, {"原包段 64 MiB", 64 << 20, 4, total / 64},
		{"原包段 256 MiB", 256 << 20, 4, max(4, total/256)},
	} {
		bodies := make([][]byte, c.workers)
		for i := range bodies {
			bodies[i] = loadBody(c.size)
		}
		saved := make([]stored, c.count)
		took, wall := run(c.workers, c.count, func(worker, number int) error {
			raw := bodies[worker]
			copy(raw, fmt.Sprintf("%016d", number))
			key := loadKey(raw)
			version, err := objects.Put(ctx, key, bytes.NewReader(raw), int64(len(raw)), packetarchive.Digest(raw))
			saved[number] = stored{key, version, int64(len(raw))}
			return err
		})
		fmt.Printf("写入 %-18s 并发 %d：%7.0f MiB/s  %6.0f 个/秒  中位 %8.1f 毫秒  P95 %8.1f 毫秒\n", c.name, c.workers, float64(c.size)*float64(c.count)/(1<<20)/wall.Seconds(), float64(c.count)/wall.Seconds(), percentile(took, 50), percentile(took, 95))
		if c.size >= 64<<20 {
			const block = 1 << 20
			took, wall = run(16, 2000, func(_, _ int) error {
				item := saved[mathrand.IntN(len(saved))]
				body, err := objects.Range(ctx, item.key, item.version, mathrand.Int64N(item.size-block), block)
				if err != nil {
					return err
				}
				n, err := io.Copy(io.Discard, body)
				if n != block && err == nil {
					err = io.ErrUnexpectedEOF
				}
				return errors.Join(err, body.Close())
			})
			fmt.Printf("读取 1 MiB 片段 %-10s 并发 16：%7.0f MiB/s  %6.0f 次/秒  中位 %8.1f 毫秒  P95 %8.1f 毫秒\n", "", 2000/wall.Seconds(), 2000/wall.Seconds(), percentile(took, 50), percentile(took, 95))
		}
		took, wall = run(8, len(saved), func(_, number int) error { return objects.Remove(ctx, saved[number].key, saved[number].version) })
		fmt.Printf("删除 %-18s 并发 8：%6.0f 个/秒  中位 %8.1f 毫秒\n", c.name, float64(len(saved))/wall.Seconds(), percentile(took, 50))
	}
}

// TestStorageCrashWrite 持续写入，每次收到成功应答后把对象记入 SB_SOAK_LEDGER，供断电后核对。
func TestStorageCrashWrite(t *testing.T) {
	objects := loadObjects(t, "sb-load-crash")
	ledger, err := os.OpenFile(os.Getenv("SB_SOAK_LEDGER"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	require(t, err)
	defer ledger.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Duration(soakSetting("SECONDS", 60))*time.Second)
	defer cancel()
	var mu sync.Mutex
	var group sync.WaitGroup
	for worker := range 6 {
		group.Go(func() {
			for ctx.Err() == nil {
				raw := loadBody([]int{16 << 10, 1 << 20, 8 << 20}[worker%3])
				key := loadKey(raw)
				version, err := objects.Put(ctx, key, bytes.NewReader(raw), int64(len(raw)), packetarchive.Digest(raw))
				if err != nil {
					return
				}
				mu.Lock()
				_, _ = fmt.Fprintf(ledger, "%s %s %d\n", key, version, len(raw))
				mu.Unlock()
			}
		})
	}
	group.Wait()
}

func TestStorageCrashVerify(t *testing.T) {
	objects := loadObjects(t, "sb-load-crash")
	ledger, err := os.Open(os.Getenv("SB_SOAK_LEDGER"))
	require(t, err)
	defer ledger.Close()
	total, lost := 0, 0
	for lines := bufio.NewScanner(ledger); lines.Scan(); {
		var key, version string
		var size int64
		_, err := fmt.Sscan(lines.Text(), &key, &version, &size)
		require(t, err)
		total++
		got, found, err := objects.Locate(t.Context(), key, size, key[strings.LastIndex(key, "/")+1:])
		if err != nil || !found || got != version {
			if lost++; lost <= 5 {
				fmt.Println("丢失或损坏", size, found, err)
			}
		}
	}
	fmt.Printf("断电前已确认 %d 个，核对后丢失或损坏 %d 个\n", total, lost)
	if total == 0 || lost > 0 {
		t.Fail()
	}
}
