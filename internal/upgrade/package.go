package upgrade

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Package 是已经打开并核对过清单的发行包。
type Package struct {
	Manifest Manifest
	Size     int64
	Signed   bool
	source   io.Closer
	entries  map[string]entry
	raw      []byte
	mark     []byte
}

// entry 是包中的一个文件，来自压缩包或已经解压的目录。
type entry struct {
	size uint64
	open func() (io.ReadCloser, error)
}

func (p *Package) Close() error { return p.source.Close() }

// Open 打开发行包并核对签名和清单。key 为空时不核对签名，只用于在本机由部署管理员直接安装。
// name 也可以是解压后的全量包目录，首次安装时使用。
func Open(name string, key ed25519.PublicKey) (*Package, error) {
	if info, err := os.Lstat(name); err == nil && info.IsDir() {
		return openDirectory(name, key)
	}
	file, err := os.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	p, err := openArchive(file)
	if err == nil {
		err = p.verify(key)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return p, nil
}

func openDirectory(name string, key ed25519.PublicKey) (*Package, error) {
	root, err := os.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	p := &Package{source: root, entries: map[string]entry{}}
	err = fs.WalkDir(root.FS(), ".", func(name string, item fs.DirEntry, err error) error {
		if err != nil || item.IsDir() {
			return err
		}
		info, err := item.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || len(p.entries) > maxFiles+2 {
			return ErrPackage
		}
		p.Size += info.Size()
		p.entries[name] = entry{uint64(info.Size()), func() (io.ReadCloser, error) { return root.Open(name) }}
		return nil
	})
	if err == nil {
		err = p.verify(key)
	}
	if err == nil && p.Manifest.Kind != KindFull {
		err = errors.New("增量包请直接使用压缩文件")
	}
	if err != nil {
		root.Close()
		return nil, err
	}
	return p, nil
}

func openArchive(file *os.File) (*Package, error) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxPackageBytes {
		return nil, ErrPackage
	}
	archive, err := zip.NewReader(file, info.Size())
	if err != nil || len(archive.File) == 0 || len(archive.File) > maxFiles+2 {
		return nil, ErrPackage
	}
	p := &Package{Size: info.Size(), source: file, entries: map[string]entry{}}
	for _, item := range archive.File {
		// 全部内容位于一个顶层目录下，解压后不会散落在当前目录。
		_, name, found := strings.Cut(item.Name, "/")
		if !found || strings.HasSuffix(item.Name, "/") {
			continue
		}
		if _, repeated := p.entries[name]; repeated || !item.Mode().IsRegular() || item.UncompressedSize64 > maxDeltaFile {
			return nil, ErrPackage
		}
		p.entries[name] = entry{item.UncompressedSize64, item.Open}
	}
	return p, nil
}

// verify 读取清单并核对签名，通过之后才解析其中的内容。
func (p *Package) verify(key ed25519.PublicKey) (err error) {
	if p.raw, err = p.read(manifestName, maxManifestBytes); err != nil {
		return err
	}
	if _, p.Signed = p.entries[signatureName]; p.Signed {
		if p.mark, err = p.read(signatureName, 4096); err != nil {
			return err
		}
	}
	if key != nil {
		if !p.Signed {
			return ErrUnsigned
		}
		if err = verifySignature(p.raw, p.mark, key); err != nil {
			return err
		}
	}
	p.Manifest, err = parseManifest(p.raw)
	return err
}

func (p *Package) read(name string, limit int64) ([]byte, error) {
	item, found := p.entries[name]
	if !found || item.size > uint64(limit) {
		return nil, ErrPackage
	}
	body, err := item.open()
	if err != nil {
		return nil, ErrPackage
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || uint64(len(raw)) != item.size {
		return nil, ErrPackage
	}
	return raw, nil
}

// Stage 在 releases 下生成完整的目标版本目录并返回目录名。installed 是正在使用的版本目录，增量包以它为基础。
// 已经存在且内容一致的目录直接复用，不完整的目录会重新生成。
func (p *Package) Stage(ctx context.Context, releases, installed string) (string, error) {
	if p.Manifest.Arch != runtime.GOARCH {
		return "", fmt.Errorf("升级包适用于 %s，本机是 %s", p.Manifest.Arch, runtime.GOARCH)
	}
	return p.expand(ctx, releases, installed)
}

func (p *Package) expand(ctx context.Context, releases, installed string) (string, error) {
	m := p.Manifest
	target := filepath.Join(releases, m.Label())
	if verifyTree(ctx, target, m) == nil {
		return m.Label(), nil
	}
	var base map[string]File
	if m.Kind == KindUpdate {
		old, err := Installed(installed)
		if err != nil || old.Tree != m.Base.Tree {
			current := old.Version
			if err != nil {
				current = "未知版本"
			}
			return "", fmt.Errorf("这个增量包只能用于 %s，当前安装的是 %s，请改用全量包", m.Base.Version, current)
		}
		base = make(map[string]File, len(old.Files))
		for _, file := range old.Files {
			base[file.Path] = file
		}
	}
	var need int64 = 256 << 20
	for _, file := range m.Files {
		need += file.Size
	}
	var disk unix.Statfs_t
	if err := unix.Statfs(releases, &disk); err != nil {
		return "", err
	}
	if free := int64(disk.Bavail) * int64(disk.Bsize); free < need {
		return "", fmt.Errorf("磁盘空间不足，需要 %d MB，剩余 %d MB", need>>20, free>>20)
	}
	scratch, err := os.MkdirTemp(releases, ".staging-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(scratch)
	changes := make(map[string]Change, len(m.Changes))
	for _, change := range m.Changes {
		changes[change.Path] = change
	}
	for _, file := range m.Files {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		change, carried := changes[file.Path]
		var content []byte
		switch {
		case m.Kind == KindFull:
			content, err = p.read(file.Path, maxDeltaFile)
		case carried && change.From == "":
			content, err = p.read("payload/"+file.Path, maxDeltaFile)
		case carried:
			content, err = p.patched(installed, base[change.From], change, file)
		default:
			// 没有变化的文件取自当前版本，同样核对摘要，当前目录被改动过时不会带入新版本。
			content, err = readInstalled(installed, base[file.Path])
		}
		if err != nil {
			return "", fmt.Errorf("%s：%w", file.Path, err)
		}
		if err := writeFile(scratch, file, content); err != nil {
			return "", fmt.Errorf("%s：%w", file.Path, err)
		}
	}
	for name, content := range map[string][]byte{manifestName: p.raw, signatureName: p.mark} {
		if len(content) != 0 {
			if err := writeSynced(filepath.Join(scratch, name), content, 0644); err != nil {
				return "", err
			}
		}
	}
	if err := os.Chmod(scratch, 0755); err != nil {
		return "", err
	}
	if err := verifyTree(ctx, scratch, m); err != nil {
		return "", err
	}
	if err := os.RemoveAll(target); err != nil {
		return "", err
	}
	if err := os.Rename(scratch, target); err != nil {
		return "", err
	}
	return m.Label(), syncDirectory(releases)
}

func (p *Package) patched(installed string, old File, change Change, file File) ([]byte, error) {
	previous, err := readInstalled(installed, old)
	if err != nil {
		return nil, err
	}
	delta, err := p.read("payload/"+change.Path+".delta", maxDeltaFile)
	if err != nil {
		return nil, err
	}
	return applyDelta(previous, delta, file.Size)
}

// Installed 读取已安装版本的清单。清单随程序目录一起保存，由部署管理员所有。
func Installed(directory string) (Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(directory, manifestName))
	if err != nil {
		return Manifest{}, err
	}
	return parseManifest(raw)
}

func readInstalled(directory string, file File) ([]byte, error) {
	if file.Path == "" {
		return nil, ErrPackage
	}
	content, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(file.Path)))
	if err != nil {
		return nil, err
	}
	if digest(content) != file.SHA256 {
		return nil, errors.New("当前版本的文件被改动过，请改用全量包")
	}
	return content, nil
}

func digest(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func writeFile(root string, file File, content []byte) error {
	if int64(len(content)) != file.Size || digest(content) != file.SHA256 {
		return ErrPackage
	}
	name := filepath.Join(root, filepath.FromSlash(file.Path))
	if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
		return err
	}
	mode := os.FileMode(0644)
	if file.Executable {
		mode = 0755
	}
	return writeSynced(name, content, mode)
}

func writeSynced(name string, content []byte, mode os.FileMode) error {
	file, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, bytes.NewReader(content))
	return errors.Join(err, file.Chmod(mode), file.Sync(), file.Close())
}

// verifyTree 逐个核对目录中的文件与清单一致，不允许缺少、多出或替换。
func verifyTree(ctx context.Context, directory string, m Manifest) error {
	stored, err := Installed(directory)
	if err != nil {
		return err
	}
	if stored.Tree != m.Tree {
		return errors.New("程序目录与清单不一致")
	}
	seen := 0
	files := make(map[string]File, len(m.Files))
	for _, file := range m.Files {
		files[file.Path] = file
	}
	err = filepath.WalkDir(directory, func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return errors.Join(err, ctx.Err())
		}
		relative, err := filepath.Rel(directory, name)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if relative == manifestName || relative == signatureName {
			return nil
		}
		file, known := files[relative]
		if !known || !entry.Type().IsRegular() {
			return fmt.Errorf("程序目录中有清单以外的文件：%s", relative)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); info.Mode().Perm()&0022 != 0 || !ok || stat.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("程序文件可被其他用户改写：%s", relative)
		}
		sum, err := fileDigest(name)
		if err != nil {
			return err
		}
		if info.Size() != file.Size || sum != file.SHA256 || info.Mode().Perm()&0100 != 0 != file.Executable {
			return fmt.Errorf("程序文件与清单不一致：%s", relative)
		}
		seen++
		return nil
	})
	if err == nil && seen != len(files) {
		err = errors.New("程序目录缺少文件")
	}
	return err
}

func fileDigest(name string) (string, error) {
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	_, err = io.Copy(sum, file)
	return hex.EncodeToString(sum.Sum(nil)), err
}

func syncDirectory(name string) error {
	directory, err := os.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
