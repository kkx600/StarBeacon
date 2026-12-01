package packetanalysis

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestNativeArgumentsKeepFilterInOneOfflineOption(t *testing.T) {
	expression := `http.request.uri contains "$value" && tcp.port == 443`
	args, err := NativeArguments(expression)
	expected := []string{"-n", "-2", "-r", EvidencePath, "-T", "pdml", "--display-filter=" + expression}
	if err != nil || !slices.Equal(args, expected) {
		t.Fatal("表达式必须与固定输入和输出格式独立", args, err)
	}
	args, err = NativeArguments("   ")
	if err != nil || !slices.Equal(args, expected[:6]) {
		t.Fatal("空过滤器不应引入捕获参数", args, err)
	}
}

func TestNativeArgumentsRejectUnboundedAndUnsupportedInput(t *testing.T) {
	for _, filter := range []string{
		"$example()", "http contains \"未闭合", "tcp\x00", string([]byte{0xff}), strings.Repeat("x", MaxFilterSize+1),
	} {
		if args, err := NativeArguments(filter); args != nil || !errors.Is(err, ErrDisplayFilter) {
			t.Fatal("无效过滤器进入解析流程", err)
		}
	}
}
