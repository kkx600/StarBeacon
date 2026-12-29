package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kkx600/StarBeacon/internal/agent"
	"github.com/kkx600/StarBeacon/internal/app"
	"github.com/kkx600/StarBeacon/internal/deploy"
	"github.com/kkx600/StarBeacon/internal/nicconfig"
	"github.com/kkx600/StarBeacon/internal/responsescript"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

// command 执行不启动采集服务的子命令，返回是否已经处理。
func command(arguments []string) (bool, error) {
	if len(arguments) == 0 {
		return false, nil
	}
	switch arguments[0] {
	case nicconfig.Command:
		if err := nicconfig.Main(arguments[1:], os.Stderr); err != nil {
			return true, fmt.Errorf("网卡配置未完成：%w", err)
		}
		return true, nil
	case upgrade.Command:
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		// 停止后核对本机任务、规则事务和未解除的租约，有未决责任时不切换程序。
		return true, upgrade.Main(ctx, arguments[1:], os.Stdout, upgrade.Collector{Inspect: agent.InspectStoppedForUpdate, Detecting: agent.DetectingVersion})
	case deploy.Command:
		return true, deploy.Main(context.Background(), arguments[1:], os.Stdout, deploy.Services{})
	}
	return false, nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == responsescript.WorkerCommand {
		if responsescript.WorkerMain() != 0 {
			os.Exit(1)
		}
		return
	}
	if handled, err := command(os.Args[1:]); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	app.Main("agent")
}
