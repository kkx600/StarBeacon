package packetanalysis

import (
	"errors"
	"strings"
	"testing"
)

func TestReadKeyLogKeepsUsableLinesOnly(t *testing.T) {
	random, secret, master := strings.Repeat("ab", 32), strings.Repeat("CD", 32), strings.Repeat("ef", 48)
	content := "# 浏览器生成\r\nCLIENT_TRAFFIC_SECRET_0 " + random + "  " + secret + "\r\nCLIENT_RANDOM " + random + " " + master + "\n\nCLIENT_RANDOM " + random + " " + master + "\nRSA abc def\nCLIENT_RANDOM 12 34\n"
	keys, count, skipped, err := ReadKeyLog([]byte(content))
	if err != nil || count != 2 || skipped != 2 || strings.Count(string(keys), "\n") != 2 || !strings.HasPrefix(string(keys), "CLIENT_RANDOM "+random+" "+master+"\n") {
		t.Fatal("没有只保留可用且不重复的密钥", count, skipped, err, string(keys))
	}
	for name, input := range map[string]string{"空": "", "只有注释": "# x\n", "证书私钥": "-----BEGIN PRIVATE KEY-----\nabc\n", "过长": strings.Repeat("x", MaxKeyLogBytes+1)} {
		if _, _, _, err := ReadKeyLog([]byte(input)); !errors.Is(err, ErrKeyLog) {
			t.Error("没有拒绝无效内容", name)
		}
	}
}
