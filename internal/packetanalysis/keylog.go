package packetanalysis

import (
	"bytes"
	"errors"
	"slices"
)

// MaxKeyLogBytes 限制单次导入的会话密钥日志，约可容纳七千个会话。
const MaxKeyLogBytes = 1536 << 10

var ErrKeyLog = errors.New("内容不是有效的 TLS 会话密钥日志。每行应为标签、客户端随机数和密钥三项，由浏览器或服务端通过 SSLKEYLOGFILE 生成")

// ReadKeyLog 提取可用的会话密钥，去掉注释、重复和无法识别的行。密钥只能解密对应的会话，不含证书私钥。
func ReadKeyLog(content []byte) (keys []byte, count, skipped int, err error) {
	if len(content) > MaxKeyLogBytes {
		return nil, 0, 0, ErrKeyLog
	}
	var lines [][]byte
	for line := range bytes.SplitSeq(content, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		line = bytes.Join(bytes.Fields(line), []byte{' '})
		if !keyLogValid(line) {
			skipped++
			continue
		}
		lines = append(lines, line)
	}
	slices.SortFunc(lines, bytes.Compare)
	lines = slices.CompactFunc(lines, bytes.Equal)
	if len(lines) == 0 {
		return nil, 0, skipped, ErrKeyLog
	}
	return append(bytes.Join(lines, []byte{'\n'}), '\n'), len(lines), skipped, nil
}
