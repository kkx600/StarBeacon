package upgrade

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBackupConnectsToExternalDatabases(t *testing.T) {
	root := t.TempDir()
	credentials := filepath.Join(root, "credentials")
	if err := os.MkdirAll(credentials, 0700); err != nil {
		t.Fatal(err)
	}
	const address = "postgresql://starbeacon_backup:p%2Fw%40d%3A1@db.example.test:6432/starbeacon?sslmode=verify-full&sslrootcert=/etc/starbeacon/trust/dependencies.crt\n"
	if err := os.WriteFile(filepath.Join(credentials, BackupCredential), []byte(address), 0600); err != nil {
		t.Fatal(err)
	}
	want := []string{"PGHOST=db.example.test", "PGPORT=6432", "PGUSER=starbeacon_backup", "PGPASSWORD=p/w@d:1", "PGDATABASE=starbeacon", "PGSSLMODE=verify-full", "PGSSLROOTCERT=/etc/starbeacon/trust/dependencies.crt"}
	for _, service := range []string{"", DatabaseClient} {
		var command []string
		s := &Services{Config: Config{Database: true, Backups: filepath.Join(root, "backups"+service), Credentials: credentials, DatabaseService: service, Project: "starbeacon-platform", ComposeEnv: filepath.Join(root, "platform.env")},
			run: func(_ context.Context, output io.Writer, environment []string, name string, arguments ...string) error {
				command = append([]string{name}, arguments...)
				for _, item := range want {
					if !slices.Contains(environment, item) {
						t.Error(service, "没有提供连接信息", item)
					}
				}
				_, err := io.WriteString(output, "dump")
				return err
			}}
		name, err := s.Backup(t.Context(), root, "test")
		if err != nil {
			t.Fatal(err)
		}
		if raw, err := os.ReadFile(name); err != nil || string(raw) != "dump" {
			t.Error("备份内容没有保存", err)
		}
		line := strings.Join(command, " ")
		if strings.Contains(line, "p/w@d") || strings.Contains(line, "p%2Fw") {
			t.Error("密码出现在命令行", line)
		}
		if service == DatabaseClient && (command[0] != "docker" || !strings.Contains(line, "--env PGPASSWORD") || !strings.Contains(line, DatabaseClient+" --format=custom --exclude-table-data=")) {
			t.Error("没有使用随附的客户端", line)
		}
		if service == "" && command[0] != "pg_dump" {
			t.Error("没有使用主机上的客户端", line)
		}
	}
	s := &Services{Config: Config{Database: true, Backups: filepath.Join(root, "missing"), Credentials: credentials},
		run: func(context.Context, io.Writer, []string, string, ...string) error { return exec.ErrNotFound }}
	if _, err := s.Backup(t.Context(), root, "test"); err == nil || !strings.Contains(err.Error(), "PostgreSQL 客户端") {
		t.Error("缺少客户端时没有说明", err)
	}
	if left, _ := filepath.Glob(filepath.Join(root, "missing", "*")); len(left) != 0 {
		t.Error("失败后留下了不完整的备份", left)
	}
	if err := os.Remove(filepath.Join(credentials, BackupCredential)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Backup(t.Context(), root, "test"); err == nil || !strings.Contains(err.Error(), "自行备份") {
		t.Error("没有备份账号时没有说明", err)
	}
	if err := os.WriteFile(filepath.Join(credentials, BackupCredential), []byte("not a url"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Backup(t.Context(), root, "test"); err == nil || errors.Is(err, exec.ErrNotFound) {
		t.Error("连接信息无效时仍执行备份", err)
	}
}
