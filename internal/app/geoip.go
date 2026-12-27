package app

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/kkx600/StarBeacon/internal/geoip"
)

// openGeoIP 打开归属地库。未指定路径时使用安装目录自带的文件；读取失败只影响归属地显示，不阻止平台启动。
func openGeoIP(path string) *geoip.Database {
	explicit := path != ""
	if !explicit {
		program, err := os.Executable()
		if err != nil {
			return nil
		}
		path = filepath.Join(filepath.Dir(program), "..", "share", "geoip", "ip2region_v4.xdb")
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
