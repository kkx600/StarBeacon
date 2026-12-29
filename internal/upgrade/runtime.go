package upgrade

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	ModeSystemd = "systemd"
	ModeDocker  = "docker"
)

// Ready 是一个服务的就绪地址。只接受本机地址，返回内容中带有版本号。
type Ready struct {
	URL string `json:"url"`
	// CA 与 ServerName 用于核对本机 HTTPS 证书。
	CA         string `json:"ca,omitempty"`
	ServerName string `json:"server_name,omitempty"`
}

// Config 由部署脚本生成，由部署管理员所有。
type Config struct {
	SchemaVersion int    `json:"schema_version"`
	Product       string `json:"product"`
	Mode          string `json:"mode"`
	Root          string `json:"root"`
	PublicKey     string `json:"public_key"`
	// Inbox 是服务账号可写的目录，页面上传的升级包和请求放在这里。
	Inbox string `json:"inbox"`
	// Report 是页面读取升级状态的目录，只有部署管理员可写。
	Report string `json:"report"`
	// Units 是裸机方式管理的服务，按启动顺序排列。
	Units []string `json:"units,omitempty"`
	// Reload 是切换版本后需要重新载入的服务，例如提供页面的 Nginx。没有运行时跳过。
	Reload []string `json:"reload,omitempty"`
	// ComposeEnv 是容器方式的变量文件，Services 是升级时重建的服务。
	ComposeEnv string   `json:"compose_env,omitempty"`
	Project    string   `json:"project,omitempty"`
	Services   []string `json:"services,omitempty"`
	// Database 为真时由本机执行数据库迁移。多台平台主机只在其中一台开启。
	Database bool `json:"database,omitempty"`
	// DatabaseService 是随附数据库的容器服务名，备份时在容器内执行。DatabaseClient 表示数据库不在本机，用容器中的客户端连接。
	// 为空时使用主机上的 pg_dump。
	DatabaseService string `json:"database_service,omitempty"`
	Credentials     string `json:"credentials,omitempty"`
	Backups         string `json:"backups,omitempty"`
	// DataDir 是采集器的数据目录，切换前核对没有未完成的任务。
	DataDir string  `json:"data_dir,omitempty"`
	Ready   []Ready `json:"ready"`
}

// DatabaseClient 是只提供数据库客户端的容器服务。系统软件源中的客户端版本往往低于数据库，不能导出。
const DatabaseClient = "database-client"

// BackupCredential 是备份账号连接信息的文件名。
const BackupCredential = "backup-url"

var (
	unitPattern    = regexp.MustCompile(`^[a-z][a-z0-9@._-]{0,63}\.service$`)
	servicePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
)

func LoadConfig(name string) (Config, error) {
	var c Config
	info, err := os.Lstat(name)
	if err != nil {
		return c, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 64<<10 {
		return c, errors.New("升级配置必须是其他用户不能修改的普通文件")
	}
	raw, err := os.ReadFile(name)
	if err != nil {
		return c, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c); err != nil {
		return c, fmt.Errorf("升级配置格式错误：%w", err)
	}
	return c, c.validate()
}

func (c Config) validate() error {
	if c.SchemaVersion != 1 || c.Product != ProductPlatform && c.Product != ProductCollector || c.Mode != ModeSystemd && c.Mode != ModeDocker {
		return errors.New("升级配置的产品或部署方式无效")
	}
	for _, name := range []string{c.Root, c.PublicKey, c.Inbox, c.Report} {
		if !filepath.IsAbs(name) || filepath.Clean(name) != name {
			return errors.New("升级配置中的目录必须是绝对路径")
		}
	}
	if len(c.Ready) == 0 {
		return errors.New("升级配置缺少就绪地址")
	}
	for _, ready := range c.Ready {
		u, err := url.Parse(ready.URL)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" || u.Scheme == "https" && ready.CA == "" {
			return errors.New("就绪地址必须是本机地址，HTTPS 需要指定 CA")
		}
	}
	if c.Mode == ModeSystemd && (len(c.Units) == 0 || slices.ContainsFunc(append(slices.Clone(c.Units), c.Reload...), func(name string) bool { return !unitPattern.MatchString(name) })) {
		return errors.New("升级配置缺少服务名称")
	}
	if c.Mode == ModeDocker && len(c.Services) == 0 || (c.Mode == ModeDocker || c.DatabaseService != "") && (!filepath.IsAbs(c.ComposeEnv) || !servicePattern.MatchString(c.Project)) ||
		slices.ContainsFunc(append(slices.Clone(c.Services), cmp.Or(c.DatabaseService, "none")), func(name string) bool { return !servicePattern.MatchString(name) }) {
		return errors.New("升级配置缺少容器项目、变量文件或服务名称")
	}
	return nil
}

// Encode 核对后输出配置文件内容。
func (c Config) Encode() ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(c, "", " ")
	return append(raw, '\n'), err
}

type runner func(ctx context.Context, output io.Writer, environment []string, name string, arguments ...string) error

func execute(ctx context.Context, output io.Writer, environment []string, name string, arguments ...string) error {
	command := exec.CommandContext(ctx, name, arguments...)
	command.Env = append(os.Environ(), environment...)
	command.Stdout = output
	command.WaitDelay = 5 * time.Second
	var problem tail
	command.Stderr = &problem
	if err := command.Run(); err != nil {
		if text := strings.TrimSpace(problem.String()); text != "" {
			return fmt.Errorf("%s：%s", filepath.Base(name), text)
		}
		return fmt.Errorf("%s：%w", filepath.Base(name), err)
	}
	return nil
}

// tail 只保留错误输出的末尾，够定位问题，也不会无限增长。
type tail struct{ content []byte }

func (t *tail) Write(content []byte) (int, error) {
	t.content = append(t.content, content...)
	if extra := len(t.content) - 2048; extra > 0 {
		t.content = append(t.content[:0], t.content[extra:]...)
	}
	return len(content), nil
}
func (t *tail) String() string { return strings.ToValidUTF8(string(t.content), "") }

// Services 按部署方式管理本机的服务。
type Services struct {
	Config Config
	// Inspect 在采集器停止后核对本地任务和租约。
	Inspect func(context.Context, string) error
	// Detecting 返回数据目录对应的检测引擎正在运行的版本，以及引擎进程是否存在。
	Detecting func(context.Context, string) (version string, alive bool)
	// Wait 是等待新版本就绪的最长时间。
	Wait time.Duration
	run  runner
}

func (s *Services) command(ctx context.Context, output io.Writer, environment []string, name string, arguments ...string) error {
	if s.run != nil {
		return s.run(ctx, output, environment, name, arguments...)
	}
	return execute(ctx, output, environment, name, arguments...)
}

func (s *Services) compose(ctx context.Context, output io.Writer, environment []string, directory string, arguments ...string) error {
	base := []string{"compose", "--project-name", s.Config.Project, "--env-file", s.Config.ComposeEnv, "--file", filepath.Join(directory, "docker/compose.yaml")}
	// 现场需要调整端口、资源或挂载时写在这个文件里，升级不会覆盖。
	if override := filepath.Join(filepath.Dir(s.Config.ComposeEnv), "compose.override.yaml"); exists(override) {
		base = append(base, "--file", override)
	}
	return s.command(ctx, output, append(environment, "SB_RELEASE="+directory), "docker", append(base, arguments...)...)
}

func exists(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

func (s *Services) current() string { return filepath.Join(s.Config.Root, currentName) }

func (s *Services) Stop(ctx context.Context) error {
	if s.Config.Mode == ModeSystemd {
		units := slices.Clone(s.Config.Units)
		slices.Reverse(units)
		return s.command(ctx, io.Discard, nil, "systemctl", append([]string{"stop"}, units...)...)
	}
	directory, err := filepath.EvalSymlinks(s.current())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.compose(ctx, io.Discard, nil, directory, append([]string{"stop", "--timeout", "45"}, s.Config.Services...)...)
}

func (s *Services) Start(ctx context.Context, directory string) error {
	// 容器方式也在主机上装有升级服务和网卡配置服务，同样随版本更新。
	if err := s.installUnits(ctx, directory); err != nil {
		return err
	}
	if s.Config.Mode == ModeSystemd {
		if err := s.command(ctx, io.Discard, nil, "systemctl", append([]string{"start"}, s.Config.Units...)...); err != nil {
			return err
		}
		if len(s.Config.Reload) == 0 {
			return nil
		}
		return s.command(ctx, io.Discard, nil, "systemctl", append([]string{"try-reload-or-restart"}, s.Config.Reload...)...)
	}
	// 容器在创建时确定程序目录，切换版本必须重建；数据都在挂载的目录和卷中。
	return s.compose(ctx, io.Discard, nil, directory, append([]string{"up", "--detach", "--no-deps", "--force-recreate"}, s.Config.Services...)...)
}

// installUnits 更新由发行包提供的服务单元。现场的调整应写在 systemd 的 drop-in 目录中。
func (s *Services) installUnits(ctx context.Context, directory string) error {
	changed := false
	units, err := filepath.Glob(filepath.Join(directory, "systemd", "*"))
	if err != nil {
		return err
	}
	for _, unit := range units {
		content, err := os.ReadFile(unit)
		if err != nil {
			return err
		}
		target := filepath.Join(unitDirectory, filepath.Base(unit))
		installed, err := os.ReadFile(target)
		// 没有安装的单元表示这台主机不运行该服务，升级不替管理员启用。
		if errors.Is(err, os.ErrNotExist) || err == nil && string(installed) == string(content) {
			continue
		}
		if err != nil {
			return err
		}
		if err := replaceFile(target, content, 0644); err != nil {
			return err
		}
		changed = true
	}
	if !changed {
		return nil
	}
	return s.command(ctx, io.Discard, nil, "systemctl", "daemon-reload")
}

var unitDirectory = "/etc/systemd/system"

func replaceFile(name string, content []byte, mode os.FileMode) error {
	temporary, err := os.CreateTemp(filepath.Dir(name), ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	_, err = temporary.Write(content)
	if err = errors.Join(err, temporary.Chmod(mode), temporary.Sync(), temporary.Close()); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), name)
}

func (s *Services) Guard(ctx context.Context) error {
	if s.Inspect == nil || s.Config.DataDir == "" {
		return nil
	}
	return s.Inspect(ctx, s.Config.DataDir)
}

func (s *Services) Migrate(ctx context.Context, directory string, schema int) error {
	if !s.Config.Database {
		return nil
	}
	// 程序是静态的，容器方式也直接在主机上运行，数据库在本机端口提供。
	environment, err := s.credentials(map[string]string{"SB_MIGRATION_DATABASE_URL": "migration-url", "SB_RUNTIME_DB_PASSWORD": "db-app-password"})
	if err != nil {
		return err
	}
	return s.command(ctx, io.Discard, environment, filepath.Join(directory, "bin/starbeaconctl"), "migrate", "--to", strconv.Itoa(schema))
}

func (s *Services) credentials(names map[string]string) ([]string, error) {
	var out []string
	for variable, name := range names {
		raw, err := os.ReadFile(filepath.Join(s.Config.Credentials, name))
		if err != nil {
			return nil, fmt.Errorf("读取凭据 %s：%w", name, err)
		}
		out = append(out, variable+"="+strings.TrimSpace(string(raw)))
	}
	return out, nil
}

// databaseEnvironment 把备份账号的连接信息拆成客户端使用的环境变量。客户端不会展开环境变量中的完整地址，
// 写在命令行上又会让其他用户看到密码。
func (s *Services) databaseEnvironment() ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(s.Config.Credentials, BackupCredential))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("没有自有数据库的备份账号，不能导出。请自行备份数据库，升级时选择跳过备份；建立备份账号的方法见部署手册")
	}
	if err != nil {
		return nil, fmt.Errorf("读取数据库连接信息：%w", err)
	}
	u, err := url.Parse(strings.TrimSpace(string(raw)))
	if err != nil || u.Hostname() == "" || u.User == nil {
		return nil, errors.New("数据库连接信息无效")
	}
	password, _ := u.User.Password()
	out := []string{"PGHOST=" + u.Hostname(), "PGPORT=" + cmp.Or(u.Port(), "5432"), "PGUSER=" + u.User.Username(), "PGPASSWORD=" + password, "PGDATABASE=" + strings.TrimPrefix(u.Path, "/")}
	for name, variable := range map[string]string{"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT"} {
		if value := u.Query().Get(name); value != "" {
			out = append(out, variable+"="+value)
		}
	}
	return out, nil
}

// dumpArguments 不导出原包的会话索引数据。它的体量随流量增长，缺少时查看原包会自动从归档重建。
var dumpArguments = []string{"--format=custom", "--exclude-table-data=packet_archive_flow_indexes"}

// Backup 导出业务数据库。证据与索引体量大，由现场的快照策略负责，这里只保证结构和业务数据可以恢复。
func (s *Services) Backup(ctx context.Context, directory, name string) (string, error) {
	if !s.Config.Database || s.Config.Backups == "" {
		return "", nil
	}
	if err := os.MkdirAll(s.Config.Backups, 0700); err != nil {
		return "", err
	}
	target := filepath.Join(s.Config.Backups, "database-"+name+".dump")
	file, err := os.OpenFile(target+".partial", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer os.Remove(target + ".partial")
	if s.Config.DatabaseService == DatabaseClient {
		var environment []string
		if environment, err = s.databaseEnvironment(); err == nil {
			arguments := []string{"run", "--rm", "--no-TTY"}
			for _, item := range environment {
				name, _, _ := strings.Cut(item, "=")
				arguments = append(arguments, "--env", name)
			}
			err = s.compose(ctx, file, environment, directory, append(append(arguments, DatabaseClient), dumpArguments...)...)
		}
	} else if s.Config.DatabaseService != "" {
		err = s.compose(ctx, file, nil, directory, append(append([]string{"exec", "--no-TTY", s.Config.DatabaseService, "pg_dump", "--username=postgres"}, dumpArguments...), "starbeacon")...)
	} else {
		var environment []string
		if environment, err = s.databaseEnvironment(); err == nil {
			if err = s.command(ctx, file, environment, "pg_dump", dumpArguments...); errors.Is(err, exec.ErrNotFound) {
				err = errors.New("没有找到 pg_dump，请安装 PostgreSQL 客户端，或确认已自行备份后跳过")
			}
		}
	}
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return "", err
	}
	if err := os.Rename(target+".partial", target); err != nil {
		return "", err
	}
	s.trimBackups()
	return target, nil
}

// trimBackups 只保留最近三份由升级产生的备份，手动备份由管理员自行清理。
func (s *Services) trimBackups() {
	names, _ := filepath.Glob(filepath.Join(s.Config.Backups, "database-*.dump"))
	names = slices.DeleteFunc(names, func(name string) bool { return strings.HasPrefix(filepath.Base(name), "database-manual-") })
	slices.SortFunc(names, func(a, b string) int { return modified(b).Compare(modified(a)) })
	for _, name := range names[min(3, len(names)):] {
		_ = os.Remove(name)
	}
}

func modified(name string) time.Time {
	info, err := os.Stat(name)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func (s *Services) Check(ctx context.Context, release Release) error {
	wait := s.Wait
	if wait == 0 {
		wait = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for _, ready := range s.Config.Ready {
		var last error
		for {
			if last = probe(ctx, ready, release); last == nil {
				break
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("%s %w", cmp.Or(ready.ServerName, ready.URL), last)
			case <-time.After(time.Second):
			}
		}
	}
	return nil
}

// probe 核对服务已经就绪，并且运行的正是目标版本，避免旧进程没有退出时误判。
func probe(ctx context.Context, ready Ready, release Release) error {
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	if ready.CA != "" {
		raw, err := os.ReadFile(ready.CA)
		if err != nil {
			return err
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(raw) {
			return errors.New("就绪地址的 CA 无效")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: ready.ServerName}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(call, http.MethodGet, ready.URL, nil)
	if err != nil {
		return err
	}
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return errors.New("服务还没有响应")
	}
	defer response.Body.Close()
	var body struct {
		Version string `json:"version"`
		Commit  string `json:"commit"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&body); err != nil || response.StatusCode != http.StatusOK {
		return fmt.Errorf("服务还没有就绪（%d）", response.StatusCode)
	}
	if body.Version != release.Version || body.Commit != release.Commit {
		return fmt.Errorf("正在运行的是 %s，不是 %s", body.Version, release.Version)
	}
	return nil
}
