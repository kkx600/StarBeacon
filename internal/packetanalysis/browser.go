package packetanalysis

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

const (
	browseIdle = 5 * time.Minute
	browseOpen = 5 * time.Minute
	// 未取走的结果保留到会话结束，超过数量时丢弃最早的一份。
	browseResults = 16
)

var ErrBrowseBusy = errors.New("同时查看的原包已达上限，请稍后重试")

// BrowseInput 描述一份要载入的原包。Key 须包含租户、对象版本和密钥摘要，内容变化后不会误用旧会话。
type BrowseInput struct {
	Key   string
	Bytes int64
	Stage func(context.Context, *os.File) error
	// Keys 在载入时读取会话密钥，为空时不解密。
	Keys     func(context.Context) ([]byte, error)
	KeyCount int
	Ports    map[string]uint16
	// Origin 由 Stage 填写，随结果返回。
	Origin *BrowseOrigin
}

// Browser 保留最近使用的解析会话，翻页和选包不必重新下载、载入原包。
type Browser struct {
	staging string
	limit   int
	open    func(ctx context.Context, input string, keys *os.File, ports map[string]uint16) (*BrowseSession, error)
	idle    time.Duration

	mu      sync.Mutex
	entries map[string]*browseEntry
}

type browseEntry struct {
	ready   chan struct{}
	err     error
	session *BrowseSession
	results []*browseResult
	users   int
	used    time.Time
	expire  *time.Timer
}

func NewBrowser(runner *Runner, staging string, limit int) *Browser {
	return &Browser{staging: staging, limit: max(1, limit), open: runner.Browse, idle: browseIdle, entries: map[string]*browseEntry{}}
}

type browseResult struct {
	name  string
	done  chan struct{}
	value any
	err   error
}

// Query 在已载入的会话中执行查询，首次使用时载入原包。调用方提前离开时载入和查询继续完成，
// 以相同的 name 再次调用即可取得结果，不会重新计算。
func (b *Browser) Query(ctx context.Context, input BrowseInput, name string, query func(context.Context, *BrowseSession) (any, error)) (any, error) {
	entry, err := b.acquire(ctx, input)
	if err != nil {
		return nil, err
	}
	defer b.release(input.Key, entry)
	b.mu.Lock()
	at := slices.IndexFunc(entry.results, func(r *browseResult) bool { return r.name == name })
	var result *browseResult
	if at >= 0 {
		result = entry.results[at]
	} else {
		result = &browseResult{name: name, done: make(chan struct{})}
		entry.results = append(entry.results, result)
		if len(entry.results) > browseResults {
			entry.results = slices.Delete(entry.results, 0, 1)
		}
		go func() {
			defer close(result.done)
			<-entry.ready
			if result.err = entry.err; result.err != nil {
				return
			}
			result.value, result.err = query(context.WithoutCancel(ctx), entry.session)
			if errors.Is(result.err, ErrBrowseClosed) || errors.Is(result.err, ErrOutputLimit) {
				b.drop(input.Key, entry)
			}
		}()
	}
	b.mu.Unlock()
	select {
	case <-result.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	b.mu.Lock()
	entry.results = slices.DeleteFunc(entry.results, func(r *browseResult) bool { return r == result })
	b.mu.Unlock()
	return result.value, result.err
}

func (b *Browser) acquire(ctx context.Context, input BrowseInput) (*browseEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if entry := b.entries[input.Key]; entry != nil {
		entry.users++
		return entry, nil
	}
	if len(b.entries) >= b.limit && !b.evict() {
		return nil, ErrBrowseBusy
	}
	entry := &browseEntry{ready: make(chan struct{}), users: 1}
	b.entries[input.Key] = entry
	go func() {
		load, cancel := context.WithTimeout(context.WithoutCancel(ctx), browseOpen)
		defer cancel()
		entry.session, entry.err = b.load(load, input)
		close(entry.ready)
		if entry.err != nil {
			b.drop(input.Key, entry)
		}
	}()
	return entry, nil
}

// evict 结束最久未用的空闲会话，为新的原包腾出位置。
func (b *Browser) evict() bool {
	var oldest string
	for key, entry := range b.entries {
		if entry.users == 0 && (oldest == "" || entry.used.Before(b.entries[oldest].used)) {
			oldest = key
		}
	}
	if oldest == "" {
		return false
	}
	b.remove(oldest, b.entries[oldest])
	return true
}

func (b *Browser) load(ctx context.Context, input BrowseInput) (*BrowseSession, error) {
	release, err := packetarchive.ReserveStaging(b.staging, input.Bytes)
	if err != nil {
		return nil, err
	}
	defer release()
	file, err := os.CreateTemp(b.staging, ".packet-browse-")
	if err != nil {
		return nil, err
	}
	// 解析进程启动后持有文件，目录中的名称可以立即删除，异常退出也不会留下原包。
	defer os.Remove(file.Name())
	defer file.Close()
	if err := input.Stage(ctx, file); err != nil {
		return nil, err
	}
	if err := file.Chmod(0o444); err != nil {
		return nil, err
	}
	var keys *os.File
	if input.Keys != nil {
		material, err := input.Keys(ctx)
		if err != nil {
			return nil, err
		}
		keys, err = privateKeyFile(material)
		clear(material)
		if err != nil {
			return nil, err
		}
		defer keys.Close()
	}
	session, err := b.open(ctx, file.Name(), keys, input.Ports)
	if err != nil {
		return nil, err
	}
	session.origin = input.Origin
	if keys != nil {
		session.keys = input.KeyCount
	}
	return session, nil
}

func (b *Browser) release(key string, entry *browseEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	entry.used = time.Now()
	if entry.users--; entry.users > 0 || b.entries[key] != entry {
		return
	}
	if entry.expire != nil {
		entry.expire.Stop()
	}
	entry.expire = time.AfterFunc(b.idle, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.entries[key] == entry && entry.users == 0 && time.Since(entry.used) >= b.idle {
			b.remove(key, entry)
		}
	})
}

func (b *Browser) drop(key string, entry *browseEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries[key] == entry {
		b.remove(key, entry)
	}
}

// remove 需要持有锁。会话在载入完成后关闭。
func (b *Browser) remove(key string, entry *browseEntry) {
	delete(b.entries, key)
	if entry.expire != nil {
		entry.expire.Stop()
	}
	go func() {
		<-entry.ready
		if entry.session != nil {
			entry.session.Close()
		}
	}()
}

// Close 结束全部会话，用于平台停止。
func (b *Browser) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, entry := range b.entries {
		b.remove(key, entry)
	}
}
