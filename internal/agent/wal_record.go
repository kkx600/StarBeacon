package agent

import (
	"encoding/binary"
	"encoding/json"
	"errors"
)

// 待传记录的首字节。早期版本保存为 JSON 对象，以左花括号开头，升级后仍能读取。
const pendingBinary = 1

var errPendingRecord = errors.New("本地待传记录已损坏")

// encode 依次写入格式标记、路由长度、路由和事件原文。事件已经是二进制，不再转换成文本。
func (p Pending) encode() []byte {
	out := make([]byte, 0, 1+binary.MaxVarintLen32+len(p.Route)+len(p.Record))
	out = append(out, pendingBinary)
	out = binary.AppendUvarint(out, uint64(len(p.Route)))
	return append(append(out, p.Route...), p.Record...)
}

// decodePending 解析一条待传记录。Record 可能直接指向 raw，只在当前数据库事务内有效。
func decodePending(raw []byte) (p Pending, err error) {
	if len(raw) > 0 && raw[0] == '{' {
		return p, json.Unmarshal(raw, &p)
	}
	if len(raw) < 2 || raw[0] != pendingBinary {
		return p, errPendingRecord
	}
	size, used := binary.Uvarint(raw[1:])
	body := raw[1+max(used, 0):]
	if used <= 0 || size > uint64(len(body)) {
		return p, errPendingRecord
	}
	return Pending{Route: string(body[:size]), Record: body[size:]}, nil
}
