package upgrade

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func randomBytes(source *mathrand.Rand, size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte(source.Uint32())
	}
	return out
}

func TestDeltaRestoresArbitraryChanges(t *testing.T) {
	source := mathrand.New(mathrand.NewPCG(1, 2))
	old := randomBytes(source, 200_000)
	// 模拟程序重新编译：中间插入代码，其后每隔一段的地址发生变化。
	rebuilt := slices.Concat(old[:60_000], randomBytes(source, 3_000), old[60_000:])
	for at := 63_000; at+4 < len(rebuilt); at += 40 {
		rebuilt[at] += 12
	}
	delta, err := makeDelta(old, rebuilt)
	if err != nil || len(delta) > 12_000 {
		t.Fatal("局部变化没有得到足够小的差分", len(delta), err)
	}
	cases := map[string][2][]byte{
		"重新编译": {old, rebuilt}, "没有变化": {old, old}, "旧文件为空": {nil, old}, "新文件为空": {old, nil}, "都为空": {nil, nil}, "短文件": {[]byte("abc"), []byte("abd")},
		"完全不同": {old, randomBytes(source, 90_000)}, "截短": {old, old[150_000:]}, "前后对调": {old, slices.Concat(old[100_000:], old[:100_000])}, "重复内容": {bytes.Repeat([]byte{7}, 50_000), bytes.Repeat([]byte{7}, 70_001)},
	}
	for range 60 {
		next := slices.Clone(old[:20_000+source.IntN(180_000)])
		for range 1 + source.IntN(12) {
			at := source.IntN(len(next))
			switch source.IntN(3) {
			case 0:
				next[at]++
			case 1:
				next = slices.Insert(next, at, randomBytes(source, source.IntN(900))...)
			default:
				next = slices.Delete(next, at, min(len(next), at+source.IntN(2_000)))
			}
		}
		cases[string(rune(len(cases)))] = [2][]byte{old, next}
	}
	for name, pair := range cases {
		delta, err := makeDelta(pair[0], pair[1])
		if err != nil {
			t.Fatal(name, err)
		}
		if got, err := applyDelta(pair[0], delta, int64(len(pair[1]))); err != nil || !bytes.Equal(got, pair[1]) {
			t.Fatal("差分还原结果不一致", name, err)
		}
	}
	// 损坏或超出声明大小的差分必须报错，不能越界或无限占用内存。
	for at := range len(delta) {
		if at%37 != 0 {
			continue
		}
		broken := slices.Clone(delta)
		broken[at] ^= 0x55
		if got, err := applyDelta(old, broken, int64(len(rebuilt))); err == nil && len(got) != len(rebuilt) {
			t.Fatal("损坏的差分得到了错误长度")
		}
	}
	for _, broken := range [][]byte{nil, delta[:4], delta[:len(delta)/2], append(slices.Clone(delta), 1)} {
		if _, err := applyDelta(old, broken, int64(len(rebuilt))); err == nil {
			t.Fatal("残缺的差分被接受")
		}
	}
	if _, err := applyDelta(old, delta, math.MaxInt64); err == nil {
		t.Fatal("接受了与声明不同的大小")
	}
}

func TestVersionOrder(t *testing.T) {
	ordered := []string{"v0.9.10", "v1.0.0-alpha", "v1.0.0-alpha.1", "v1.0.0-rc.2", "v1.0.0-rc.10", "v1.0.0", "v1.0.1", "v1.2.0", "v1.10.0", "v2.0.0"}
	for i := range ordered {
		for j := range ordered {
			if got := Compare(ordered[i], ordered[j]); got < 0 != (i < j) || got > 0 != (i > j) {
				t.Fatal("版本先后判断错误", ordered[i], ordered[j], got)
			}
		}
	}
}

// fixture 在目录中生成一个版本的程序文件。
type fixture struct {
	t       *testing.T
	root    string
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{t: t, root: t.TempDir(), public: public, private: private}
}

func (f fixture) full(version string, files map[string]string) string {
	f.t.Helper()
	directory := filepath.Join(f.root, "build", version)
	for name, content := range files {
		target := filepath.Join(directory, name)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0600); err != nil {
			f.t.Fatal(err)
		}
	}
	if _, err := Seal(directory, Manifest{Product: ProductPlatform, Version: version, Commit: strings.Repeat("a", 40), Arch: runtime.GOARCH, BuiltAt: time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC), DatabaseSchema: 119}, f.private); err != nil {
		f.t.Fatal(err)
	}
	output := filepath.Join(f.root, version+".zip")
	if err := Archive(directory, output); err != nil {
		f.t.Fatal(err)
	}
	return output
}

func (f fixture) stage(name, releases, installed string) (string, error) {
	f.t.Helper()
	p, err := Open(name, f.public)
	if err != nil {
		return "", err
	}
	defer p.Close()
	return p.Stage(f.t.Context(), releases, installed)
}

func versionFiles(marker string, assets ...string) map[string]string {
	source := mathrand.New(mathrand.NewPCG(9, 9))
	files := map[string]string{"bin/starbeacon": string(randomBytes(source, 120_000)) + marker, "share/geo.xdb": strings.Repeat("地址库", 9_000), "install.sh": "#!/bin/bash\n", "www/index.html": marker}
	for _, name := range assets {
		files["www/assets/"+name] = strings.Repeat("export const page = 1;\n", 900) + marker
	}
	return files
}

func TestFullAndUpdatePackagesProduceTheSameTree(t *testing.T) {
	f := newFixture(t)
	releases := filepath.Join(f.root, "releases")
	if err := os.Mkdir(releases, 0755); err != nil {
		t.Fatal(err)
	}
	old := f.full("v1.0.0", versionFiles("one", "app-AAAAAAAA.js", "gone-BBBBBBBB.js"))
	next := f.full("v1.0.1", versionFiles("two", "app-CCCCCCCC.js"))
	update := filepath.Join(f.root, "update.zip")
	m, err := BuildUpdate(t.Context(), old, next, update, f.private)
	if err != nil {
		t.Fatal(err)
	}
	if m.Base.Version != "v1.0.0" || len(m.Changes) != 3 || slices.ContainsFunc(m.Changes, func(c Change) bool { return c.Path == "share/geo.xdb" }) {
		t.Fatal("增量包应只携带变化的文件", m.Changes)
	}
	if i := slices.IndexFunc(m.Changes, func(c Change) bool { return c.Path == "www/assets/app-CCCCCCCC.js" }); m.Changes[i].From != "www/assets/app-AAAAAAAA.js" {
		t.Fatal("带摘要的前端文件没有找到对应的旧文件")
	}
	sizes := [2]int64{}
	for i, name := range []string{next, update} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		sizes[i] = info.Size()
	}
	if sizes[1]*10 > sizes[0] {
		t.Fatal("增量包没有明显变小", sizes)
	}
	label, err := f.stage(old, releases, "")
	if err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(releases, label)
	upgraded, err := f.stage(update, releases, installed)
	if err != nil {
		t.Fatal(err)
	}
	// 重复展开直接复用已有目录；用全量包得到的内容与增量包完全一致。
	again, err := f.stage(next, releases, "")
	if err != nil || again != upgraded {
		t.Fatal("全量包与增量包得到了不同的版本", again, upgraded, err)
	}
	if info, err := os.Stat(filepath.Join(releases, upgraded, "bin/starbeacon")); err != nil || info.Mode().Perm() != 0755 {
		t.Fatal("程序没有执行权限", err)
	}
	if _, err := os.Stat(filepath.Join(releases, upgraded, "www/assets/gone-BBBBBBBB.js")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("旧版本独有的文件被带入新版本")
	}
	// 目录被改动后重新展开会恢复原样。
	if err := os.WriteFile(filepath.Join(releases, upgraded, "www/index.html"), []byte("tampered"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.stage(next, releases, ""); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(filepath.Join(releases, upgraded, "www/index.html")); string(content) != "two" {
		t.Fatal("被改动的程序目录没有恢复")
	}
	entries, _ := os.ReadDir(releases)
	if len(entries) != 2 {
		t.Fatal("残留了临时目录", entries)
	}
}

func TestUpdateRequiresTheExactInstalledVersion(t *testing.T) {
	f := newFixture(t)
	old, next := f.full("v1.0.0", versionFiles("one")), f.full("v1.0.2", versionFiles("three"))
	other := f.full("v1.0.1", versionFiles("two"))
	update := filepath.Join(f.root, "update.zip")
	if _, err := BuildUpdate(t.Context(), old, next, update, f.private); err != nil {
		t.Fatal(err)
	}
	releases := t.TempDir()
	label, err := f.stage(other, releases, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.stage(update, releases, filepath.Join(releases, label)); err == nil || !strings.Contains(err.Error(), "只能用于 v1.0.0，当前安装的是 v1.0.1") {
		t.Fatal("增量包用在了其他版本上", err)
	}
	if _, err := f.stage(update, releases, ""); err == nil {
		t.Fatal("没有安装旧版本时接受了增量包")
	}
	if label, err = f.stage(old, releases, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(releases, label, "bin/starbeacon"), []byte("changed"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := f.stage(update, releases, filepath.Join(releases, label)); err == nil || !strings.Contains(err.Error(), "被改动过") {
		t.Fatal("在被改动的程序上应用了差分", err)
	}
	for _, pair := range [][2]string{{next, old}, {old, old}, {update, next}} {
		if _, err := BuildUpdate(t.Context(), pair[0], pair[1], filepath.Join(f.root, "wrong.zip"), nil); err == nil {
			t.Fatal("用不合适的两个包生成了增量包", pair)
		}
	}
}

// rewrite 重新打包并修改其中的内容。
func rewrite(t *testing.T, input, output string, change func(name string, content []byte) (string, []byte)) {
	t.Helper()
	source, err := zip.OpenReader(input)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	file, err := os.Create(output)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	target := zip.NewWriter(file)
	for _, entry := range source.File {
		body, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, _ := io.ReadAll(body)
		body.Close()
		name, content := change(entry.Name, content)
		if name == "" {
			continue
		}
		part, err := target.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPackageRejectsTampering(t *testing.T) {
	f := newFixture(t)
	original := f.full("v1.0.0", versionFiles("one"))
	stranger, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Open(original, stranger); !errors.Is(err, ErrSignature) {
		t.Fatal("接受了其他密钥签名的包", err)
	}
	manifest := "starbeacon-platform/" + manifestName
	edited := func(edit func(*Manifest)) func(string, []byte) (string, []byte) {
		return func(name string, content []byte) (string, []byte) {
			if name != manifest {
				return name, content
			}
			var m Manifest
			if err := json.Unmarshal(content, &m); err != nil {
				t.Fatal(err)
			}
			edit(&m)
			raw, _ := json.Marshal(m)
			return name, raw
		}
	}
	for name, tc := range map[string]struct {
		change func(string, []byte) (string, []byte)
		key    ed25519.PublicKey
		want   error
	}{
		"去掉签名": {func(name string, content []byte) (string, []byte) {
			if strings.HasSuffix(name, signatureName) {
				return "", nil
			}
			return name, content
		}, f.public, ErrUnsigned},
		"改高版本号":  {edited(func(m *Manifest) { m.Version = "v9.0.0" }), f.public, ErrSignature},
		"清单越出目录": {edited(func(m *Manifest) { m.Files[0].Path = "../../etc/passwd"; m.Tree = tree(m.Files) }), nil, ErrPackage},
		"清单重复文件": {edited(func(m *Manifest) { m.Files = append(m.Files, m.Files[0]); m.Tree = tree(m.Files) }), nil, ErrPackage},
		"清单摘要不符": {edited(func(m *Manifest) { m.Files[0].Size++ }), nil, ErrPackage},
	} {
		t.Run(name, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "changed.zip")
			rewrite(t, original, output, tc.change)
			if _, err := Open(output, tc.key); !errors.Is(err, tc.want) {
				t.Fatal("没有识别被改动的包", err)
			}
		})
	}
	// 清单和签名没有变化，但文件内容被替换。
	output := filepath.Join(f.root, "swapped.zip")
	rewrite(t, original, output, func(name string, content []byte) (string, []byte) {
		if strings.HasSuffix(name, "bin/starbeacon") {
			content[100] ^= 1
		}
		return name, content
	})
	releases := t.TempDir()
	if _, err := f.stage(output, releases, ""); !errors.Is(err, ErrPackage) {
		t.Fatal("安装了被替换的程序", err)
	}
	if entries, _ := os.ReadDir(releases); len(entries) != 0 {
		t.Fatal("失败后留下了程序目录", entries)
	}
	for _, content := range []string{"", "not a zip"} {
		if err := os.WriteFile(output, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(output, nil); !errors.Is(err, ErrPackage) {
			t.Fatal("接受了损坏的文件", err)
		}
	}
}
