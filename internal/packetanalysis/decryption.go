package packetanalysis

import (
	"context"
	"os"
	"slices"
)

const EvidenceKeyPath = "/evidence/session.keys"
const decryptionFilter = "(tls || quic) && (http || http2 || http3)"

type DecryptionFinding struct {
	Ordinal  uint32 `json:"ordinal"`
	Protocol string `json:"protocol"`
}

// NativeDecryptionArguments 固定输入、字段范围及密钥文件，禁止从用户输入追加解析器选项。
func NativeDecryptionArguments(authorized bool) []string {
	args, _ := NativeArguments(decryptionFilter)
	if authorized {
		args = append(args, "-o", "tls.keylog_file:"+EvidenceKeyPath)
	}
	return args
}

// VerifyDecryption 对同一冻结输入做有授权密钥和无密钥的比较，只返回新增应用协议的包序号。
// 派生内容、字段值和会话秘密不进入原包导出、数据库或后续日志。
func (r *Runner) VerifyDecryption(ctx context.Context, input *os.File, archive bool, material []byte) ([]DecryptionFinding, error) {
	if r == nil || input == nil || len(material) == 0 || len(material) > MaxTLSKeyBytes || !keyLogValid(material) {
		return nil, ErrKeyReference
	}
	info, err := input.Stat()
	if err != nil || info.Size() > MaxTLSCaptureBytes {
		return nil, ErrJobLimit
	}
	keys, err := privateKeyFile(material)
	if err != nil {
		return nil, err
	}
	defer keys.Close()
	base := map[uint32][]string{}
	out := []DecryptionFinding{}
	for _, command := range []struct {
		name string
		key  *os.File
	}{{"decryption-baseline", nil}, {"decryption-verify", keys}} {
		capture, err := OpenCapture(ctx, input, archive)
		if err != nil {
			return nil, err
		}
		_, err = r.parse(ctx, input.Name(), command.key, 16<<20, func(packet Packet) error {
			frame, _, err := capture.Match(ctx, packet)
			if err != nil {
				return err
			}
			for _, layer := range packet.Layers {
				if !layer.isProtocol || layer.Name != "http" && layer.Name != "http2" && layer.Name != "http3" {
					continue
				}
				if command.key == nil {
					if len(base) >= 4096 {
						return ErrOutputLimit
					}
					base[frame.Ordinal] = append(base[frame.Ordinal], layer.Name)
					continue
				}
				item := DecryptionFinding{Ordinal: frame.Ordinal, Protocol: layer.Name}
				if slices.Contains(base[frame.Ordinal], layer.Name) || slices.Contains(out, item) {
					continue
				}
				if len(out) >= 1024 {
					return ErrOutputLimit
				}
				out = append(out, item)
			}
			return nil
		}, command.name)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
