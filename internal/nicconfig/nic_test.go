package nicconfig

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fakeSystem 用临时目录模拟 sysfs，命令直接改写其中的状态。
type fakeSystem struct {
	System
	commands  []string
	addresses map[string][]netip.Prefix
	gro       map[string]string
	refuse    string
}

func newFake(t *testing.T, names ...string) *fakeSystem {
	t.Helper()
	root := t.TempDir()
	f := &fakeSystem{addresses: map[string][]netip.Prefix{}, gro: map[string]string{}}
	f.System = System{Sys: filepath.Join(root, "sys"), Proc: filepath.Join(root, "proc"), Addresses: func(name string) ([]netip.Prefix, error) { return f.addresses[name], nil }, Run: f.run}
	for _, name := range names {
		f.write(t, name, "type", "1")
		f.write(t, name, "mtu", "1500")
		f.write(t, name, "flags", "0x1002")
		f.write(t, name, "device/vendor", "0x15ad")
		f.gro[name] = "on"
		for _, file := range []string{"sys/net/ipv4/conf/" + name + "/arp_ignore", "sys/net/ipv6/conf/" + name + "/disable_ipv6"} {
			put(t, filepath.Join(f.Proc, file), "0")
		}
	}
	return f
}

func put(t *testing.T, path, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *fakeSystem) write(t *testing.T, name, file, value string) {
	put(t, filepath.Join(f.Sys, name, file), value)
}

func (f *fakeSystem) run(command string, args ...string) ([]byte, error) {
	line := command + " " + strings.Join(args, " ")
	set := func(path, value string) { _ = os.WriteFile(path, []byte(value), 0o600) }
	switch {
	case strings.HasPrefix(line, "ethtool -k "):
		return []byte("Features for x:\ngeneric-receive-offload: " + f.gro[args[1]] + "\nlarge-receive-offload: off [fixed]\n"), nil
	case strings.HasPrefix(line, "ethtool -g "):
		return []byte("Ring parameters:\nPre-set maximums:\nRX:\t4096\nCurrent hardware settings:\nRX:\t256\n"), nil
	}
	f.commands = append(f.commands, line)
	if f.refuse != "" && strings.HasPrefix(line, f.refuse) {
		return nil, errors.New("ip 执行失败：不支持")
	}
	switch command {
	case "sysctl":
		key, value, _ := strings.Cut(args[2], "=")
		set(filepath.Join(f.Proc, "sys", key), value)
	case "ethtool":
		if args[0] == "-K" {
			f.gro[args[1]] = args[3]
		}
	case "ip":
		if args[4] == "mtu" {
			set(filepath.Join(f.Sys, args[3], "mtu"), args[5])
		} else {
			set(filepath.Join(f.Sys, args[3], "flags"), map[string]string{"up": "0x1003", "down": "0x1002"}[args[4]])
		}
	}
	return nil, nil
}

var mirror = Settings{Up: true, MTU: 9000, ReceiveOnly: true, RXRing: 4096}

func TestApplyChangesOnlyDifferencesAndReadsBack(t *testing.T) {
	f := newFake(t, "eth1.10")
	request := Request{Revision: 3, Interfaces: map[string]Settings{"eth1.10": mirror}}
	got := f.Apply(request)
	want := []string{"sysctl -q -w net/ipv4/conf/eth1.10/arp_ignore=8", "sysctl -q -w net/ipv6/conf/eth1.10/disable_ipv6=1", "ip link set dev eth1.10 mtu 9000", "ethtool -K eth1.10 gro off", "ethtool -G eth1.10 rx 4096", "ip link set dev eth1.10 up"}
	if !got.Interfaces["eth1.10"].Applied || got.Revision != 3 || !slices.Equal(f.commands, want) {
		t.Fatal("执行步骤不正确", got, f.commands)
	}
	state := f.Observe("eth1.10")
	if !state.Up || state.MTU != 9000 || *state.Coalesce || !*state.ReceiveOnly || state.RXRingMax != 4096 {
		t.Fatal("回读状态不正确", state)
	}
	// 再次执行只重试没有生效的接收缓冲，不再触碰链路。
	f.commands = nil
	f.Apply(request)
	if len(f.commands) != 1 || !strings.HasPrefix(f.commands[0], "ethtool -G") {
		t.Fatal("重复执行改动了已符合的项目", f.commands)
	}
}

func TestManagementAndVirtualInterfacesAreNeverChanged(t *testing.T) {
	f := newFake(t, "ens160", "docker0", "eth2", "eth3", "wlan0", "eth4")
	f.addresses["ens160"] = []netip.Prefix{netip.MustParsePrefix("192.0.2.8/24")}
	f.addresses["eth4"] = []netip.Prefix{netip.MustParsePrefix("fe80::1/64")}
	if err := os.RemoveAll(filepath.Join(f.Sys, "docker0", "device")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../br0", filepath.Join(f.Sys, "eth2", "master")); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(f.Proc, "net/route"), "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth3\t00000000\t010011AC\t0003\t0\t0\t0\t00000000")
	f.write(t, "wlan0", "type", "801")
	request := Request{Revision: 1, Interfaces: map[string]Settings{}}
	for _, name := range []string{"ens160", "docker0", "eth2", "eth3", "wlan0", "missing"} {
		request.Interfaces[name] = mirror
	}
	got := f.Apply(request)
	for name, row := range got.Interfaces {
		if row.Applied || row.Message == "" {
			t.Error(name+" 没有被拒绝", row)
		}
	}
	if len(f.commands) != 0 {
		t.Fatal("受保护的网卡被改动", f.commands)
	}
	// 只有链路本地地址的网卡没有承担管理。
	if reason := f.Protected("eth4"); reason != "" {
		t.Fatal(reason)
	}
}

func TestFailureIsReportedPerInterface(t *testing.T) {
	f := newFake(t, "eth1", "eth2")
	f.refuse = "ip link set dev eth1 mtu"
	got := f.Apply(Request{Revision: 1, Interfaces: map[string]Settings{"eth1": mirror, "eth2": mirror}})
	if got.Interfaces["eth1"].Applied || !strings.Contains(got.Interfaces["eth1"].Message, "不支持") || !got.Interfaces["eth2"].Applied {
		t.Fatal("单张网卡失败的结果不正确", got)
	}
}

func TestRequestFileRejectsUnsafeInput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "request.json")
	want := Request{Revision: 2, Interfaces: map[string]Settings{"eth1": mirror}}
	if err := WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	var got Request
	if err := ReadFile(path, &got); err != nil || !got.Valid() || got.Interfaces["eth1"] != mirror {
		t.Fatal(got, err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if ReadFile(link, &got) == nil {
		t.Fatal("符号链接被接受")
	}
	for i, raw := range []string{`{"revision":1,"interfaces":{},"extra":1}`, `{"revision":1}{}`, strings.Repeat(" ", maxFile+1)} {
		file := filepath.Join(dir, strconv.Itoa(i))
		put(t, file, raw)
		if ReadFile(file, new(Request)) == nil {
			t.Error("无效内容被接受", i)
		}
	}
	for name, settings := range map[string]Settings{"../eth0": mirror, "-eth0": mirror, "eth0;reboot": mirror, "sixteencharacter": mirror, "eth1": {MTU: 100}, "eth2": {MTU: 1500, RXRing: -1}} {
		if (Request{Revision: 1, Interfaces: map[string]Settings{name: settings}}).Valid() {
			t.Error("无效配置被接受", name, settings)
		}
	}
}
