package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
	"github.com/shirou/gopsutil/v4/process"
)

// 装载检查和重放使用相同的隔离与预算，不向原生引擎暴露采集器状态目录。
func executeBounded(ctx context.Context, binary, job, input, output string, args []string, binds ...string) (boundedLog, int64, string, error) {
	var log boundedLog
	call, cancel := context.WithTimeout(ctx, 120*time.Second+inputRuleTime(input))
	defer cancel()
	cmd, err := sandboxCommand(call, binary, job, input, output, args, binds...)
	if err != nil {
		return log, 0, "isolation", err
	}
	cmd.Stdout, cmd.Stderr = &log, &log
	started := time.Now()
	if err = cmd.Start(); err != nil {
		return log, 0, "isolation", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	limit := ""
	for {
		select {
		case err = <-done:
			if call.Err() != nil && limit == "" {
				limit = "time"
			}
			if limit != "" && err == nil {
				err = call.Err()
			}
			return log, time.Since(started).Milliseconds(), limit, err
		case <-ticker.C:
			// Linux 用 ulimit 限制地址空间。按进程树统计要反复扫描整个 /proc，会占满一个处理器核心。
			if runtime.GOOS != "linux" {
				proc, err := process.NewProcess(int32(cmd.Process.Pid))
				if err == nil && processTreeRSS(call, proc) > 1536*1024*1024 {
					limit = "memory"
					cancel()
				}
			}
			var total int64
			_ = filepath.WalkDir(output, func(_ string, entry os.DirEntry, err error) error {
				if err == nil && !entry.IsDir() {
					if info, err := entry.Info(); err == nil {
						total += info.Size()
					}
				}
				return nil
			})
			if total > 64*1024*1024 {
				limit = "output"
				cancel()
			}
		}
	}
}

type inspectionFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

func offlineConfig(source, input string, candidates ...string) (string, string, error) {
	configPath := filepath.Join(input, "suricata.yaml")
	configSHA, err := copyBounded(source, configPath, 2*1024*1024)
	if err != nil {
		return "", "", err
	}
	config, err := readRegularBounded(configPath, 2*1024*1024, true)
	if err != nil || control.Digest(config) != configSHA {
		return "", "", errors.New("隔离检测配置的固定快照无法核验")
	}
	baseProfile := replayProfileFor(config)
	profile := baseProfile
	var policy rulepolicy.Policy
	if len(candidates) == 1 {
		_, policy, err = rulepolicy.Split(candidates[0])
		if err != nil {
			return "", "", err
		}
	}
	var files []inspectionFile
	for _, item := range []struct{ name, key string }{{"classification.config", "classification-file"}, {"reference.config", "reference-config-file"}, {"threshold.config", "threshold-file"}} {
		destination := filepath.Join(input, item.name)
		origin := filepath.Join(filepath.Dir(source), item.name)
		digest := control.Digest(nil)
		if item.name == "threshold.config" && len(candidates) == 1 {
			immutable := filepath.Join(filepath.Dir(source), "threshold.base")
			if _, observed := os.Lstat(immutable); observed == nil {
				origin = immutable
			} else if !errors.Is(observed, os.ErrNotExist) {
				return "", "", observed
			}
			baseline, err := readRegularBounded(origin, 1024*1024, false)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return "", "", err
			}
			effective, _, err := rulepolicy.Render(policy, baseline, time.Now().UTC())
			if err != nil || len(effective) > 1024*1024 {
				return "", "", rulepolicy.ErrPolicy
			}
			if err := durableFile(destination, effective); err != nil {
				return "", "", err
			}
			digest = control.Digest(effective)
		} else if _, err := os.Stat(origin); os.IsNotExist(err) {
			if err = durableFile(destination, nil); err != nil {
				return "", "", err
			}
		} else if digest, err = copyBounded(origin, destination, 1024*1024); err != nil {
			return "", "", err
		}
		files = append(files, inspectionFile{Name: item.name, SHA256: digest})
		profile += item.key + ": " + quote(destination) + "\n"
	}
	if err = durableFile(filepath.Join(input, "replay.yaml"), []byte(profile)); err != nil {
		return "", "", err
	}
	// 原生 YAML 需要绝对路径，资格摘要只绑定其固定剖面及辅助文件字节，不能绑定临时目录。
	canonical, err := json.Marshal(struct {
		Profile string           `json:"profile"`
		Files   []inspectionFile `json:"files"`
	}{Profile: baseProfile, Files: files})
	if err != nil {
		return "", "", err
	}
	return configSHA, string(canonical), nil
}
