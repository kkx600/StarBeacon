package main

import "testing"

func TestSubcommandsDoNotStartTheCollector(t *testing.T) {
	for _, arguments := range [][]string{nil, {"--version"}, {"unknown"}} {
		if handled, err := command(arguments); handled || err != nil {
			t.Fatal("普通启动参数被当作子命令", arguments, err)
		}
	}
	for _, arguments := range [][]string{{"upgrade"}, {"upgrade", "unknown"}, {"upgrade", "status", "--config", "/does/not/exist"}, {"upgrade", "apply", "extra"}} {
		if handled, err := command(arguments); !handled || err == nil {
			t.Fatal("无效的升级命令没有报错", arguments)
		}
	}
}
