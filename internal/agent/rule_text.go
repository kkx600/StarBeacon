package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/control"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/status"
)

const maxRuleJournal = control.MaxRuleText*4/3 + 8192

// 保留最近几份正文，同一规则包的装载检查、两次重放和发布只下载一次，回退也能直接取用。
const ruleTextCopies = 3

func ruleFileTime(path string) time.Duration {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return control.RuleLoadTime(min(info.Size(), control.MaxRuleText))
}

func inputRuleTime(input string) (total time.Duration) {
	files, _ := filepath.Glob(filepath.Join(input, "*.rules"))
	for _, name := range files {
		total += ruleFileTime(name)
	}
	return total
}

// 发布最多包含装载检查、热重载以及失败后的旧包检查与重载，另为正文下载预留时间。
func taskTime(c control.Command) time.Duration {
	limit := 2 * time.Minute
	if rules := control.TaskRules(c.Kind, c.Payload); rules != nil && rules.Detached() {
		limit += 5*time.Minute + 4*control.RuleLoadTime(rules.Bytes)
	}
	return limit
}

// ruleCachePath 保存引擎编译后的规则匹配库，内容可随时重建。引擎自行清理七天未用的文件。
func (e *Engine) ruleCachePath() string {
	return filepath.Join(filepath.Dir(e.Config.StatePath), "rule-cache")
}

func (e *Engine) ruleCacheBind(mode string) []string {
	path := e.ruleCachePath()
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		return nil
	}
	return []string{mode, path, path}
}

func (e *Engine) ruleTextDir() string {
	return filepath.Join(filepath.Dir(e.Config.StatePath), "rule-text")
}

// loadRuleText 按已签名任务中的摘要补齐正文，来源依次为本机留存、正在使用的规则和平台下载。
func (e *Engine) loadRuleText(ctx context.Context, c control.Command, p *control.RulePackage) error {
	if p == nil || !p.Detached() {
		return nil
	}
	dir := e.ruleTextDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	name := filepath.Join(dir, p.SHA256+".rules")
	for _, path := range []string{name, e.Config.SuricataRulesPath} {
		if path == "" {
			continue
		}
		raw, err := readRegularBounded(path, control.MaxRuleText, false)
		if err == nil && int64(len(raw)) == p.Bytes && control.Digest(raw) == p.SHA256 {
			return e.useRuleText(p, raw)
		}
	}
	if err := e.downloadRuleText(ctx, c, *p, name); err != nil {
		return err
	}
	raw, err := readRegularBounded(name, control.MaxRuleText, true)
	if err != nil {
		return err
	}
	pruneRuleText(dir, name)
	return e.useRuleText(p, raw)
}

func (e *Engine) useRuleText(p *control.RulePackage, raw []byte) error {
	text := string(raw)
	if control.Digest(raw) != p.SHA256 || control.RuleCount(text) != p.Rules {
		return errors.New("规则正文与已签名任务不一致")
	}
	p.Text, p.Bytes, p.Rules = text, 0, 0
	return nil
}

func (e *Engine) downloadRuleText(ctx context.Context, c control.Command, p control.RulePackage, name string) error {
	if e.ReplayClient == nil {
		return errors.New("平台规则连接不可用")
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	for {
		err := e.receiveRuleText(call, c, p, name)
		// 多台采集器同时发布时平台限制并发传输，排队期间继续重试。
		if code := status.Code(err); code != codes.ResourceExhausted && code != codes.Unavailable {
			return err
		}
		if !pause(call, 2*time.Second) {
			return err
		}
	}
}

func (e *Engine) receiveRuleText(ctx context.Context, c control.Command, p control.RulePackage, name string) error {
	stream, err := e.ReplayClient.DownloadRulePackage(ctx, &sensorv1.RulePackageRequest{CommandId: c.ID, Sha256: p.SHA256}, grpc.UseCompressor(gzip.Name))
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(name), ".download-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	hash := sha256.New()
	sink := io.MultiWriter(f, hash)
	var size int64
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if chunk.Offset != uint64(size) || len(chunk.Data) == 0 || len(chunk.Data) > 128<<10 || size+int64(len(chunk.Data)) > p.Bytes {
			return errors.New("规则正文分块顺序或长度无效")
		}
		if _, err := sink.Write(chunk.Data); err != nil {
			return err
		}
		size += int64(len(chunk.Data))
	}
	if size != p.Bytes || hex.EncodeToString(hash.Sum(nil)) != p.SHA256 {
		return errors.New("规则正文长度或 SHA-256 不匹配")
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}

func pruneRuleText(dir, keep string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var files []os.FileInfo
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil && info.Mode().IsRegular() && strings.HasSuffix(info.Name(), ".rules") && info.Name() != filepath.Base(keep) {
			files = append(files, info)
		}
	}
	slices.SortFunc(files, func(a, b os.FileInfo) int { return cmp.Compare(b.ModTime().UnixNano(), a.ModTime().UnixNano()) })
	for i, info := range files {
		if i >= ruleTextCopies-1 {
			_ = os.Remove(filepath.Join(dir, info.Name()))
		}
	}
}
