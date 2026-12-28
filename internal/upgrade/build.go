package upgrade

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Seal 为已经准备好的程序目录生成清单并签名，目录随后即可压缩为全量包。key 为空时不签名。
func Seal(directory string, m Manifest, key ed25519.PrivateKey) (Manifest, error) {
	m.SchemaVersion, m.Kind, m.Files, m.Changes, m.Base = 1, KindFull, nil, nil, nil
	if key != nil {
		// 首次安装时由部署脚本取出保存在主机上，之后的升级包都用它核对。
		public, err := encodePublicKey(key.Public().(ed25519.PublicKey))
		if err != nil {
			return m, err
		}
		if err := os.WriteFile(filepath.Join(directory, publicKeyName), public, 0644); err != nil {
			return m, err
		}
	}
	err := filepath.WalkDir(directory, func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, err := filepath.Rel(directory, name)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if relative == manifestName || relative == signatureName {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("程序目录只能包含普通文件：%s", relative)
		}
		sum, err := fileDigest(name)
		if err != nil {
			return err
		}
		m.Files = append(m.Files, File{Path: relative, SHA256: sum, Size: info.Size(), Executable: executable(relative)})
		return nil
	})
	if err != nil {
		return m, err
	}
	slices.SortFunc(m.Files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	m.Tree = tree(m.Files)
	if err := m.validate(); err != nil {
		return m, err
	}
	raw, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return m, err
	}
	if err := os.WriteFile(filepath.Join(directory, manifestName), raw, 0644); err != nil {
		return m, err
	}
	if key == nil {
		return m, nil
	}
	return m, os.WriteFile(filepath.Join(directory, signatureName), sign(raw, key), 0644)
}

// executable 由路径决定，构建环境中的文件权限不影响发行包。
func executable(name string) bool {
	return path.Dir(name) == "bin" && path.Ext(name) == "" || path.Ext(name) == ".sh" || name == "config/bwrap"
}

// Archive 把封装好的目录压缩为全量包。时间和顺序固定，相同内容得到相同的包。
func Archive(directory, output string) error {
	m, err := Installed(directory)
	if err != nil {
		return err
	}
	return archive(output, "starbeacon-"+m.Product, m.BuiltAt, func(add func(string, bool, []byte) error) error {
		for _, name := range append([]string{manifestName, signatureName}, paths(m.Files)...) {
			content, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(name)))
			if name == signatureName && errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if err := add(name, executable(name), content); err != nil {
				return err
			}
		}
		return nil
	})
}

func paths(files []File) []string {
	names := make([]string, len(files))
	for i, file := range files {
		names[i] = file.Path
	}
	return names
}

func archive(output, top string, at time.Time, write func(func(string, bool, []byte) error) error) (err error) {
	file, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer func() {
		if err = errors.Join(err, file.Close()); err != nil {
			os.Remove(output)
		}
	}()
	target := zip.NewWriter(file)
	if err := write(func(name string, runnable bool, content []byte) error {
		header := &zip.FileHeader{Name: top + "/" + name, Method: zip.Deflate, Modified: at.UTC()}
		header.SetMode(0644)
		if runnable {
			header.SetMode(0755)
		}
		// 差分内容已经压缩过，再压缩只会变慢。
		if path.Ext(name) == ".delta" {
			header.Method = zip.Store
		}
		part, err := target.CreateHeader(header)
		if err != nil {
			return err
		}
		_, err = part.Write(content)
		return err
	}); err != nil {
		return err
	}
	return target.Close()
}

var hashedName = regexp.MustCompile(`^(.*?)-[A-Za-z0-9_-]{8}(\.[a-z0-9]+)$`)

// predecessor 找出新文件对应的旧文件。前端文件名带有内容摘要，每次构建都会变化，按去掉摘要后的名称对应。
func predecessor(name string, old map[string]File, stems map[string]string) string {
	if _, found := old[name]; found {
		return name
	}
	if stem := stemOf(name); stem != "" {
		return stems[stem]
	}
	return ""
}

func stemOf(name string) string {
	parts := hashedName.FindStringSubmatch(path.Base(name))
	if parts == nil {
		return ""
	}
	return path.Join(path.Dir(name), parts[1]+parts[2])
}

// BuildUpdate 用新旧两个全量包生成增量包。生成后立即在临时目录中还原一次，确认结果与全量包一致。
func BuildUpdate(ctx context.Context, oldPackage, newPackage, output string, key ed25519.PrivateKey) (Manifest, error) {
	old, err := Open(oldPackage, nil)
	if err != nil {
		return Manifest{}, fmt.Errorf("旧版本：%w", err)
	}
	defer old.Close()
	next, err := Open(newPackage, nil)
	if err != nil {
		return Manifest{}, fmt.Errorf("新版本：%w", err)
	}
	defer next.Close()
	from, m := old.Manifest, next.Manifest
	if from.Kind != KindFull || m.Kind != KindFull || from.Product != m.Product || from.Arch != m.Arch || Compare(from.Version, m.Version) >= 0 {
		return Manifest{}, errors.New("增量包需要同一产品、同一架构、由旧到新的两个全量包")
	}
	known, stems := map[string]File{}, map[string]string{}
	for _, file := range from.Files {
		known[file.Path] = file
		if stem := stemOf(file.Path); stem != "" {
			stems[stem] = file.Path
		}
	}
	m.Kind, m.Base, m.Changes = KindUpdate, &Base{Version: from.Version, Tree: from.Tree}, nil
	payload := map[string][]byte{}
	for _, file := range m.Files {
		if err := ctx.Err(); err != nil {
			return m, err
		}
		if before, found := known[file.Path]; found && before.SHA256 == file.SHA256 {
			continue
		}
		content, err := next.read(file.Path, maxDeltaFile)
		if err != nil {
			return m, err
		}
		change := Change{Path: file.Path}
		name, body := "payload/"+file.Path, content
		if source := predecessor(file.Path, known, stems); source != "" && len(content) > 4096 {
			previous, err := old.read(source, maxDeltaFile)
			if err != nil {
				return m, err
			}
			delta, err := makeDelta(previous, content)
			if err != nil {
				return m, err
			}
			// 压缩格式的文件差分后往往更大，此时直接携带新文件。
			if len(delta) < len(content)*3/4 {
				change.From, name, body = source, name+".delta", delta
			}
		}
		m.Changes = append(m.Changes, change)
		payload[name] = body
	}
	if err := m.validate(); err != nil {
		return m, err
	}
	raw, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return m, err
	}
	err = archive(output, "starbeacon-"+m.Product+"-update", m.BuiltAt, func(add func(string, bool, []byte) error) error {
		if err := add(manifestName, false, raw); err != nil {
			return err
		}
		if key != nil {
			if err := add(signatureName, false, sign(raw, key)); err != nil {
				return err
			}
		}
		for _, change := range m.Changes {
			name := "payload/" + change.Path
			if change.From != "" {
				name += ".delta"
			}
			if err := add(name, false, payload[name]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return m, err
	}
	if err := rehearse(ctx, oldPackage, output); err != nil {
		return m, errors.Join(fmt.Errorf("增量包还原核对失败：%w", err), os.Remove(output))
	}
	return m, nil
}

func rehearse(ctx context.Context, oldPackage, update string) error {
	scratch, err := os.MkdirTemp("", "starbeacon-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	installed := ""
	for _, name := range []string{oldPackage, update} {
		p, err := Open(name, nil)
		if err != nil {
			return err
		}
		label, err := p.expand(ctx, scratch, installed)
		p.Close()
		if err != nil {
			return err
		}
		installed = filepath.Join(scratch, label)
	}
	return nil
}
