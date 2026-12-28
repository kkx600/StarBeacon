package app

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/kkx600/StarBeacon/internal/geoip"
)

// sharedFile 返回安装目录 share 下随附文件的位置。
func sharedFile(name ...string) string {
	program, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Join(append([]string{filepath.Dir(program), "..", "share"}, name...)...)
}

// openGeoIP 打开归属地库。未指定路径时使用安装目录自带的文件；读取失败只影响归属地显示，不阻止平台启动。
func openGeoIP(path string) *geoip.Database {
	explicit := path != ""
	if !explicit {
		path = sharedFile("geoip", "ip2region_v4.xdb")
	}
	database, err := geoip.Open(path)
	if err != nil {
		if explicit || !errors.Is(err, os.ErrNotExist) {
			slog.Warn("归属地库无法读取，页面不显示归属地", "path", path, "error", err)
		}
		return nil
	}
	return database
}
