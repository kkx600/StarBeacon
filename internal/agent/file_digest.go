package agent

import (
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kkx600/StarBeacon/internal/control"
)

// fileIdentity 在文件内容改变时一定会变化：改写会更新状态变更时间，替换会更换索引节点。
type fileIdentity struct {
	device, inode  uint64
	size           int64
	modified, stat int64
}

type fileRecord struct {
	identity fileIdentity
	digest   string
	rules    int
}

// fileDigests 记住大文件的摘要。引擎、协议和心跳每几秒核对一次规则文件与引擎程序，没有改动时不重复计算。
type fileDigests struct {
	mu   sync.Mutex
	kept map[string]fileRecord
}

var observedFiles fileDigests

func identify(path string) (fileIdentity, error) {
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		return fileIdentity{}, err
	}
	return fileIdentity{device: uint64(stat.Dev), inode: uint64(stat.Ino), size: stat.Size, modified: stat.Mtim.Nano(), stat: stat.Ctim.Nano()}, nil
}

// record 返回文件的摘要。counted 为真时同时返回规则条数。
func (f *fileDigests) record(path string, limit int64, counted bool) (fileRecord, error) {
	before, err := identify(path)
	if err != nil {
		return fileRecord{}, err
	}
	f.mu.Lock()
	known, found := f.kept[path]
	f.mu.Unlock()
	if found && known.identity == before && (!counted || known.rules >= 0) {
		return known, nil
	}
	result := fileRecord{identity: before, rules: -1}
	if counted {
		raw, err := readRegularBounded(path, limit, false)
		if err != nil {
			return fileRecord{}, err
		}
		result.digest, result.rules = control.Digest(raw), ruleCount(string(raw))
	} else if result.digest, err = ruleFileDigest(path, limit); err != nil {
		return fileRecord{}, err
	}
	// 读取期间被改动，或刚刚改动过的文件不保留：文件系统的时间精度有限，紧接着的再次改动可能看不出来。
	if after, err := identify(path); err == nil && after == before && time.Since(time.Unix(0, max(before.modified, before.stat))) > 2*time.Second {
		f.mu.Lock()
		if f.kept == nil {
			f.kept = map[string]fileRecord{}
		}
		f.kept[path] = result
		f.mu.Unlock()
	}
	return result, nil
}

// digest 返回没有改动过的文件的已知摘要，其余重新计算。安装和回退规则时的核对始终读取实际内容，不使用这里的结果。
func (f *fileDigests) digest(path string, limit int64) (string, error) {
	record, err := f.record(path, limit, false)
	return record.digest, err
}
