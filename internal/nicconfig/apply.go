package nicconfig

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Local 是本机的系统访问。命令使用固定的系统目录，不受调用者环境影响。
func Local() System {
	return System{Sys: "/sys/class/net", Proc: "/proc", Addresses: localAddresses, Run: runCommand}
}

func localAddresses(name string) ([]netip.Prefix, error) {
	card, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	rows, err := card.Addrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, 0, len(rows))
	for _, row := range rows {
		prefix, err := netip.ParsePrefix(row.String())
		if err != nil {
			return nil, err
		}
		out = append(out, prefix)
	}
	return out, nil
}

func runCommand(name string, args ...string) ([]byte, error) {
	path := ""
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		if info, err := os.Stat(dir + "/" + name); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			path = dir + "/" + name
			break
		}
	}
	if path == "" {
		return nil, fmt.Errorf("系统没有安装 %s", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	raw, err := cmd.CombinedOutput()
	if err != nil {
		text := strings.ToValidUTF8(strings.TrimSpace(string(raw)), "")
		if len(text) > 200 {
			text = text[:200]
		}
		return raw, fmt.Errorf("%s 执行失败：%s", name, text)
	}
	return raw, nil
}

// Apply 逐张网卡复核并执行，只改动与期望不同的项目，避免重复执行时中断链路。
// 一张网卡失败不影响其他网卡。
func (s System) Apply(request Request) Result {
	out := Result{Revision: request.Revision, AppliedAt: time.Now().UTC(), Interfaces: map[string]Outcome{}}
	for name, settings := range request.Interfaces {
		if reason := s.Protected(name); reason != "" {
			out.Interfaces[name] = Outcome{Message: reason}
			continue
		}
		if err := s.apply(name, settings); err != nil {
			out.Interfaces[name] = Outcome{Message: err.Error()}
			continue
		}
		out.Interfaces[name] = Outcome{Applied: true}
	}
	return out
}

func (s System) apply(name string, want Settings) error {
	have := s.Observe(name)
	var steps [][]string
	if have.ReceiveOnly == nil || *have.ReceiveOnly != want.ReceiveOnly {
		ipv6, arp := "0", "0"
		if want.ReceiveOnly {
			ipv6, arp = "1", "8"
		}
		// 名称可含点号，sysctl 使用斜杠分隔才不会误解。
		steps = append(steps, []string{"sysctl", "-q", "-w", "net/ipv4/conf/" + name + "/arp_ignore=" + arp})
		if _, err := os.Stat(s.Proc + "/sys/net/ipv6/conf/" + name + "/disable_ipv6"); err == nil {
			steps = append(steps, []string{"sysctl", "-q", "-w", "net/ipv6/conf/" + name + "/disable_ipv6=" + ipv6})
		}
	}
	if have.MTU != want.MTU {
		steps = append(steps, []string{"ip", "link", "set", "dev", name, "mtu", strconv.Itoa(want.MTU)})
	}
	if have.Coalesce == nil || *have.Coalesce != want.Coalesce {
		value := "off"
		if want.Coalesce {
			value = "on"
		}
		steps = append(steps, []string{"ethtool", "-K", name, "gro", value})
		// 不少驱动没有 LRO 或把它固定为关闭，对这类网卡下发会整条失败。
		if raw, err := s.Run("ethtool", "-k", name); err == nil {
			if lro, ok := parsePairs(raw)["large-receive-offload"]; ok && !strings.Contains(lro, "[fixed]") {
				steps = append(steps, []string{"ethtool", "-K", name, "lro", value})
			}
		}
	}
	if want.RXRing != 0 && have.RXRing != want.RXRing {
		steps = append(steps, []string{"ethtool", "-G", name, "rx", strconv.Itoa(want.RXRing)})
	}
	if have.Up != want.Up {
		value := "down"
		if want.Up {
			value = "up"
		}
		steps = append(steps, []string{"ip", "link", "set", "dev", name, value})
	}
	for _, step := range steps {
		if _, err := s.Run(step[0], step[1:]...); err != nil {
			return err
		}
	}
	// 驱动可能接受命令却不改变实际值，以回读为准。
	got := s.Observe(name)
	if got.Up != want.Up || got.MTU != want.MTU || got.Coalesce != nil && *got.Coalesce != want.Coalesce {
		return errors.New("网卡驱动没有采用全部设置，请核对实际状态")
	}
	return nil
}

const Command = "apply-interfaces"

// Main 由特权单元调用。没有保存过配置时直接成功返回。
func Main(args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet(Command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	request := flags.String("request", "/var/lib/starbeacon-collector/nic/request.json", "期望配置")
	result := flags.String("result", ResultPath, "执行结果")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("不接受额外参数")
	}
	var value Request
	if err := ReadFile(*request, &value); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if !value.Valid() {
		return ErrRequest
	}
	out := Local().Apply(value)
	for name, row := range out.Interfaces {
		if !row.Applied {
			fmt.Fprintf(stderr, "%s：%s\n", name, row.Message)
		}
	}
	return WriteFile(*result, out, 0o644)
}
