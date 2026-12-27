// Package nicconfig 配置镜像网卡。采集服务没有网络管理权限，只写入期望配置；
// 独立的特权小程序逐项复核后执行，并把结果写到采集服务只能读取的位置。
package nicconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ResultPath    = "/run/starbeacon-nic/result.json"
	MaxInterfaces = 16
	maxFile       = 64 << 10
	minMTU        = 576
	maxMTU        = 9216
	maxRing       = 32768
)

// Settings 是一张镜像网卡的期望状态。
type Settings struct {
	Up  bool `json:"up"`
	MTU int  `json:"mtu"`
	// Coalesce 允许网卡合并报文（GRO 与 LRO）。合并后检测和原包看到的不是真实帧，镜像口应关闭。
	Coalesce bool `json:"coalesce"`
	// ReceiveOnly 关闭 IPv6 和 ARP 应答，网卡不向镜像网络发送任何报文。
	ReceiveOnly bool `json:"receive_only"`
	// RXRing 是接收缓冲的描述符数量，0 表示保持驱动当前值。
	RXRing int `json:"rx_ring"`
}

func (s Settings) Valid() bool {
	return s.MTU >= minMTU && s.MTU <= maxMTU && s.RXRing >= 0 && s.RXRing <= maxRing
}

// Request 同时是下次开机要恢复的配置。
type Request struct {
	Revision   int64               `json:"revision"`
	Interfaces map[string]Settings `json:"interfaces"`
}

type Outcome struct {
	Applied bool   `json:"applied"`
	Message string `json:"message,omitempty"`
}

type Result struct {
	Revision   int64              `json:"revision"`
	AppliedAt  time.Time          `json:"applied_at"`
	Interfaces map[string]Outcome `json:"interfaces"`
}

// State 是从系统读到的实际状态，无法读取的项目为空。
type State struct {
	Up          bool   `json:"up"`
	MTU         int    `json:"mtu"`
	Coalesce    *bool  `json:"coalesce,omitempty"`
	ReceiveOnly *bool  `json:"receive_only,omitempty"`
	RXRing      int    `json:"rx_ring,omitempty"`
	RXRingMax   int    `json:"rx_ring_max,omitempty"`
	Driver      string `json:"driver,omitempty"`
	SpeedMbps   int    `json:"speed_mbps,omitempty"`
}

var (
	ErrRequest = errors.New("网卡配置无效")
	namePart   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)
)

func ValidName(name string) bool {
	return namePart.MatchString(name) && filepath.Base(name) == name && !strings.Contains(name, "..")
}

func (r Request) Valid() bool {
	if r.Revision < 1 || len(r.Interfaces) > MaxInterfaces {
		return false
	}
	for name, settings := range r.Interfaces {
		if !ValidName(name) || !settings.Valid() {
			return false
		}
	}
	return true
}

// ReadFile 读取另一个账号写入的 JSON。路径被换成链接、管道或超大文件时拒绝。
func ReadFile(path string, value any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFile {
		return ErrRequest
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(raw) > maxFile {
		return ErrRequest
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrRequest
	}
	return nil
}

// WriteFile 原子替换文件，读取方不会看到写了一半的内容。
func WriteFile(path string, value any, mode fs.FileMode) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".nic-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(raw); err != nil {
		return err
	}
	if err = errors.Join(f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// System 是对操作系统的访问，用例可以替换。
type System struct {
	Sys       string // 默认 /sys/class/net
	Proc      string // 默认 /proc
	Addresses func(name string) ([]netip.Prefix, error)
	Run       func(name string, args ...string) ([]byte, error)
}

func (s System) file(parts ...string) string {
	raw, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// Protected 说明网卡为何不能在这里配置，返回空字符串表示可以配置。
// 有地址或承担默认路由的网卡用于管理和上报，改动可能使采集器失联。
func (s System) Protected(name string) string {
	if !ValidName(name) {
		return "网卡名称无效"
	}
	base := filepath.Join(s.Sys, name)
	if _, err := os.Stat(base); err != nil {
		return "网卡不存在"
	}
	if s.file(base, "type") != "1" {
		return "不是以太网卡"
	}
	if _, err := os.Stat(filepath.Join(base, "device")); err != nil {
		return "虚拟网卡由创建它的程序管理"
	}
	if _, err := os.Lstat(filepath.Join(base, "master")); err == nil {
		return "已加入网桥或聚合组"
	}
	addresses, err := s.Addresses(name)
	if err != nil {
		return "无法核对网卡地址"
	}
	for _, address := range addresses {
		if !address.Addr().IsLinkLocalUnicast() {
			return "已配置 IP 地址，用于管理或上报"
		}
	}
	for line := range strings.SplitSeq(s.file(s.Proc, "net/route"), "\n") {
		if fields := strings.Fields(line); len(fields) > 7 && fields[0] == name && fields[1] == "00000000" && fields[7] == "00000000" {
			return "承担默认路由"
		}
	}
	return ""
}

// Observe 读取网卡的实际状态，不需要特权。
func (s System) Observe(name string) State {
	base := filepath.Join(s.Sys, name)
	var out State
	out.MTU, _ = strconv.Atoi(s.file(base, "mtu"))
	if flags, err := strconv.ParseUint(s.file(base, "flags"), 0, 32); err == nil {
		out.Up = flags&unix.IFF_UP != 0
	}
	if speed, err := strconv.Atoi(s.file(base, "speed")); err == nil && speed > 0 {
		out.SpeedMbps = speed
	}
	if driver, err := os.Readlink(filepath.Join(base, "device/driver")); err == nil {
		out.Driver = filepath.Base(driver)
	}
	if raw, err := s.Run("ethtool", "-k", name); err == nil {
		features := parsePairs(raw)
		if gro, ok := features["generic-receive-offload"]; ok {
			enabled := strings.HasPrefix(gro, "on") || strings.HasPrefix(features["large-receive-offload"], "on")
			out.Coalesce = &enabled
		}
	}
	if raw, err := s.Run("ethtool", "-g", name); err == nil {
		if limits, current, ok := strings.Cut(string(raw), "Current hardware settings:"); ok {
			out.RXRingMax, _ = strconv.Atoi(parsePairs([]byte(limits))["RX"])
			out.RXRing, _ = strconv.Atoi(parsePairs([]byte(current))["RX"])
		}
	}
	ipv6, arp := s.file(s.Proc, "sys/net/ipv6/conf", name, "disable_ipv6"), s.file(s.Proc, "sys/net/ipv4/conf", name, "arp_ignore")
	if arp != "" {
		// 没有 IPv6 协议栈时不存在对应选项，本来就不会发送。
		only := arp == "8" && (ipv6 == "1" || ipv6 == "")
		out.ReceiveOnly = &only
	}
	return out
}

func parsePairs(raw []byte) map[string]string {
	out := map[string]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			out[key] = strings.TrimSpace(value)
		}
	}
	return out
}
