package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
)

func TestFileDigestsReuseOnlyUnchangedFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "active.rules")
	write := func(text string, age time.Duration) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	const first, second = "alert tcp any any -> any any (sid:1;)\n", "alert tcp any any -> any any (sid:2;)\n"
	var files fileDigests
	expect := func(want string) {
		t.Helper()
		got, err := files.record(path, 1<<20, true)
		if err != nil || got.digest != control.Digest([]byte(want)) || got.rules != 1 {
			t.Fatal("返回了过期的摘要", got, err)
		}
	}
	write(first, time.Hour)
	expect(first)
	if len(files.kept) != 0 {
		t.Fatal("刚改动过的文件不应保留")
	}
	// 修改时间可以由程序改回，状态变更时间不能，因此内容变化一定能看出来。
	write(second, time.Hour)
	expect(second)
	time.Sleep(2100 * time.Millisecond)
	expect(second)
	kept, found := files.kept[path]
	if !found {
		t.Fatal("没有保留稳定文件的摘要")
	}
	// 用可辨认的内容代替已保留的摘要，确认没有改动时不再读取文件。
	kept.digest = "kept"
	files.kept[path] = kept
	if got, err := files.digest(path, 1<<20); err != nil || got != "kept" {
		t.Fatal("没有改动时仍重新计算", got, err)
	}
	write(first, time.Hour)
	expect(first)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := files.digest(path, 1<<20); err == nil {
		t.Fatal("文件删除后仍返回摘要")
	}
}
