package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kkx600/StarBeacon/internal/app"
)

var roles = []string{"platform", "ingest", "worker"}

// role 返回本进程承担的角色。平台、接入和后台任务是同一个程序，由第一个参数或程序名区分，默认是平台。
func role(arguments []string) (string, []string) {
	if len(arguments) > 1 && slices.Contains(roles, arguments[1]) {
		return arguments[1], append([]string{arguments[0]}, arguments[2:]...)
	}
	if name, found := strings.CutPrefix(filepath.Base(arguments[0]), "starbeacon-"); found && slices.Contains(roles, name) {
		return name, arguments
	}
	return "platform", arguments
}

func main() {
	name, arguments := role(os.Args)
	os.Args = arguments
	app.Main(name)
}
