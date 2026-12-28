package packetanalysis

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type browseCall struct {
	Method string         `json:"method"`
	ID     int            `json:"id"`
	Params map[string]any `json:"params"`
}

// scriptedSession 用脚本回复代替解析进程，核对请求内容与回复处理。
func scriptedSession(t *testing.T, reply func(browseCall) string) *BrowseSession {
	t.Helper()
	input, requests := io.Pipe()
	replies, output := io.Pipe()
	var s *BrowseSession
	s = newBrowseSession(requests, replies, func() {
		_ = requests.Close()
		_ = output.Close()
	})
	close(s.exited)
	go func() {
		lines := bufio.NewScanner(input)
		for lines.Scan() {
			var call browseCall
			if json.Unmarshal(lines.Bytes(), &call) != nil {
				return
			}
			if _, err := fmt.Fprintf(output, `{"jsonrpc":"2.0","id":%d,%s}`+"\n", call.ID, reply(call)); err != nil {
				return
			}
		}
	}()
	t.Cleanup(s.Close)
	return s
}

func TestBrowsePageReportsMatchesAndFilterErrors(t *testing.T) {
	s := scriptedSession(t, func(call browseCall) string {
		switch call.Method {
		case "load", "setconf":
			return `"result":{"status":"OK"}`
		case "status":
			return `"result":{"frames":9,"duration":1.5}`
		case "check":
			if call.Params["filter"] == "http.bad" {
				return `"error":{"code":-5001,"message":"Filter invalid - \"http.bad\" is not a valid field"}`
			}
			return `"result":{"status":"OK"}`
		case "intervals":
			return `"result":{"intervals":[],"last":0,"frames":2,"bytes":1514}`
		case "frames":
			if call.Params["column0"] == "frame.time_epoch:0" {
				return `"result":[{"c":["1790000000.123456789"],"num":1}]`
			}
			if call.Params["filter"] != "tcp && !(ip.src == 192.0.2.1)" || call.Params["skip"] != nil || call.Params["limit"] != float64(50) {
				return `"error":{"code":1,"message":"查询参数不符"}`
			}
			return `"result":[{"c":["3","0.001000","192.0.2.1","198.51.100.2","HTTP","74","GET / HTTP/1.1"],"num":3},{"c":["5","0.002","192.0.2.1","198.51.100.2","TCP","1440","[TCP Retransmission]"],"num":5,"bg":"ff0000","fg":"000000"}]`
		}
		return `"error":{"code":1,"message":"未知方法"}`
	})
	if err := s.load(t.Context(), false, nil); err != nil {
		t.Fatal(err)
	}
	page, err := s.Page(t.Context(), " tcp && !(ip.src == 192.0.2.1) ", 0, 50)
	if err != nil || page.Total != 9 || page.Matched != 2 || page.Bytes != 1514 || len(page.Items) != 2 || page.StartedAt.UnixNano() != 1790000000123456789 {
		t.Fatal("包列表不正确", page, err)
	}
	if row := page.Items[0]; row.Number != 3 || row.Protocol != "HTTP" || row.Length != 74 || row.Info != "GET / HTTP/1.1" || row.Problem || !page.Items[1].Problem {
		t.Fatal("包摘要或异常标记不正确", page.Items)
	}
	if page, err = s.Page(t.Context(), "", 5, 50); err != nil || len(page.Items) != 0 {
		t.Fatal("超出匹配范围时应返回空页", page, err)
	}
	var fault *FilterError
	if _, err = s.Page(t.Context(), "http.bad", 0, 50); !errors.As(err, &fault) || !strings.Contains(fault.Detail, "not a valid field") {
		t.Fatal("没有返回过滤表达式的错误说明", err)
	}
	for _, filter := range []string{"${macro}", `"未闭合`, strings.Repeat("a", maxBrowseFilter+1)} {
		if _, err = s.Page(t.Context(), filter, 0, 50); !errors.Is(err, ErrDisplayFilter) {
			t.Fatal("没有拒绝不支持的过滤表达式", err)
		}
	}
}

func TestBrowseFrameKeepsRangesAndTruncatesLargeSources(t *testing.T) {
	large := base64.StdEncoding.EncodeToString(make([]byte, 2<<20))
	s := scriptedSession(t, func(call browseCall) string {
		return `"result":{"tree":[{"l":"Hypertext Transfer Protocol","t":"proto","fn":"http","h":[54,20],"n":[{"l":"Host: \"a\\b\"","fn":"http.host","f":"http.host == \"a\\\\b\"","h":[0,7],"ds":1},{"l":"[Request in frame: 7]","fnum":7,"g":true,"s":"Note"}]}],"bytes":"R0VU","ds":[{"name":"Reassembled TCP (2097152 bytes)","bytes":"` + large + `"}],"followers":[{"protocol":"HTTP","filter":"tcp.stream eq 0","stream":0,"sub_stream":3}]}`
	})
	s.total = 9
	frame, err := s.Frame(t.Context(), 8)
	if err != nil || len(frame.Fields) != 1 || len(frame.Sources) != 2 || len(frame.Streams) != 1 || *frame.Streams[0].SubStream != 3 {
		t.Fatal("协议树不完整", err)
	}
	http := frame.Fields[0]
	if http.Offset != 54 || http.Length != 20 || http.Children[0].Source != 1 || http.Children[0].Label != `Host: "a\b"` || http.Children[1].Frame != 7 || !http.Children[1].Generated || http.Children[1].Severity != "Note" {
		t.Fatal("字段位置或说明不正确", http)
	}
	if string(frame.Sources[0].Bytes) != "GET" || frame.Sources[0].Truncated || !frame.Sources[1].Truncated || len(frame.Sources[1].Bytes) != maxBrowseString/4*3 {
		t.Fatal("过长的重组内容没有截短", len(frame.Sources[1].Bytes))
	}
	for _, number := range []int{0, 10} {
		if _, err := s.Frame(t.Context(), number); !errors.Is(err, ErrBrowseFrame) {
			t.Fatal("没有拒绝超出范围的序号", err)
		}
	}
}

func TestBrowseFollowLimitsLongStreams(t *testing.T) {
	var asked atomic.Value
	s := scriptedSession(t, func(call browseCall) string {
		switch call.Method {
		case "intervals":
			if call.Params["filter"] == "tcp.stream eq 9" {
				return `"result":{"frames":0,"bytes":0}`
			}
			return fmt.Sprintf(`"result":{"frames":3,"bytes":%d}`, maxFollowBytes+1)
		case "frames":
			row := `{"c":["1","0","a","b","TCP","%d",""],"num":%d}`
			return `"result":[` + fmt.Sprintf(row, 100, 2) + "," + fmt.Sprintf(row, maxFollowBytes, 4) + `]`
		case "follow":
			asked.Store(call.Params["filter"])
			return `"result":{"shost":"198.51.100.2","sport":"80","sbytes":2,"chost":"192.0.2.1","cport":"4000","cbytes":3,"payloads":[{"n":2,"d":"R0VU"},{"n":2,"d":"T0s=","s":1}]}`
		}
		return `"result":{"status":"OK"}`
	})
	out, err := s.Follow(t.Context(), BrowseStream{Protocol: "TCP", Filter: "tcp.stream eq 0"})
	if err != nil || !out.Truncated || asked.Load() != "(tcp.stream eq 0) && frame.number <= 2" {
		t.Fatal("较长的数据流没有限制范围", asked.Load(), err)
	}
	if len(out.Segments) != 2 || out.Segments[0].Server || !out.Segments[1].Server || string(out.Segments[1].Bytes) != "OK" || out.Client.Port != "4000" || out.Server.Bytes != 2 {
		t.Fatal("数据流内容或方向不正确", out)
	}
	if _, err := s.Follow(t.Context(), BrowseStream{Protocol: "TCP", Filter: "tcp.stream eq 9"}); !errors.Is(err, ErrBrowseStream) {
		t.Fatal("不存在的数据流应说明原因", err)
	}
}

func TestBrowseSessionStopsOnBrokenReply(t *testing.T) {
	s := scriptedSession(t, func(call browseCall) string {
		if call.Method == "status" {
			return `"result":{"frames":1}`
		}
		return `"result":[]},"id":7`
	})
	if err := s.call(t.Context(), "status", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.call(t.Context(), "frames", nil, nil); !errors.Is(err, ErrBrowseClosed) {
		t.Fatal("无法对应的回复没有结束会话", err)
	}
	if err := s.call(t.Context(), "status", nil, nil); !errors.Is(err, ErrBrowseClosed) {
		t.Fatal("会话结束后仍接受请求", err)
	}
}

func TestBrowserKeepsResultForCallerThatLeft(t *testing.T) {
	browser := NewBrowser(nil, t.TempDir(), 1)
	defer browser.Close()
	browser.open = func(context.Context, string, *os.File, map[string]uint16) (*BrowseSession, error) {
		return scriptedSession(t, func(browseCall) string { return `"result":{"frames":1}` }), nil
	}
	input := BrowseInput{Key: "a", Bytes: 1, Stage: func(context.Context, *os.File) error { return nil }}
	proceed, runs := make(chan struct{}), 0
	query := func(context.Context, *BrowseSession) (any, error) {
		runs++
		<-proceed
		return "完成", nil
	}
	short, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := browser.Query(short, input, "stream", query); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("调用方离开后没有及时返回", err)
	}
	close(proceed)
	if value, err := browser.Query(t.Context(), input, "stream", query); err != nil || value != "完成" || runs != 1 {
		t.Fatal("再次查询没有取回已有结果", value, runs, err)
	}
	if _, err := browser.Query(t.Context(), input, "stream", query); err != nil || runs != 2 {
		t.Fatal("结果取走后应重新查询", runs, err)
	}
}

func TestBrowserReusesEvictsAndExpiresSessions(t *testing.T) {
	var opened atomic.Int32
	staging := t.TempDir()
	browser := NewBrowser(nil, staging, 2)
	browser.idle = 40 * time.Millisecond
	browser.open = func(_ context.Context, input string, _ *os.File, _ map[string]uint16) (*BrowseSession, error) {
		opened.Add(1)
		if content, err := os.ReadFile(input); err != nil || string(content) != "capture" {
			return nil, ErrCapture
		}
		return scriptedSession(t, func(browseCall) string { return `"result":{"frames":1}` }), nil
	}
	input := func(key string) BrowseInput {
		return BrowseInput{Key: key, Bytes: 7, Stage: func(_ context.Context, file *os.File) error {
			_, err := file.WriteString("capture")
			return err
		}}
	}
	use := func(key string) error {
		_, err := browser.Query(t.Context(), input(key), "status", func(ctx context.Context, s *BrowseSession) (any, error) {
			return nil, s.call(ctx, "status", nil, nil)
		})
		return err
	}
	if use("a") != nil || use("a") != nil || opened.Load() != 1 {
		t.Fatal("同一原包没有复用会话", opened.Load())
	}
	if files, _ := os.ReadDir(staging); len(files) != 0 {
		t.Fatal("载入后仍留有原包副本", files)
	}
	_, err := browser.Query(t.Context(), input("a"), "外层", func(context.Context, *BrowseSession) (any, error) {
		return browser.Query(t.Context(), input("b"), "内层", func(context.Context, *BrowseSession) (any, error) {
			if err := use("c"); !errors.Is(err, ErrBrowseBusy) {
				t.Error("全部会话使用中时应提示稍后重试", err)
			}
			return nil, nil
		})
	})
	if err != nil || use("c") != nil || opened.Load() != 3 {
		t.Fatal("没有替换空闲会话", opened.Load(), err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		browser.mu.Lock()
		left := len(browser.entries)
		browser.mu.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("空闲会话没有结束", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
	failed := input("d")
	failed.Stage = func(context.Context, *os.File) error { return ErrCapture }
	for range 2 {
		if _, err := browser.Query(t.Context(), failed, "载入", func(context.Context, *BrowseSession) (any, error) { return nil, nil }); !errors.Is(err, ErrCapture) {
			t.Fatal("载入失败没有返回原因", err)
		}
	}
	browser.Close()
}

func TestConversationPrefersApplicationStreamNearTheEvent(t *testing.T) {
	s := scriptedSession(t, func(call browseCall) string {
		switch call.Method {
		case "frames":
			row := `{"c":["%d","%s","a","b","%s","100",""],"num":%d}`
			return `"result":[` + strings.Join([]string{fmt.Sprintf(row, 1, "0.0", "TCP", 1), fmt.Sprintf(row, 2, "0.5", "HTTP", 2), fmt.Sprintf(row, 3, "9.0", "HTTP", 3), fmt.Sprintf(row, 4, "9.5", "TLSv1.3", 4)}, ",") + `]`
		case "frame":
			if call.Params["frame"] != float64(3) {
				return `"error":{"code":1,"message":"选错了数据包"}`
			}
			return `"result":{"tree":[],"bytes":"","followers":[{"protocol":"TCP","filter":"tcp.stream eq 0"},{"protocol":"TLS","filter":"tcp.stream eq 0"},{"protocol":"HTTP","filter":"tcp.stream eq 0"},{"protocol":"HTTP2","filter":"tcp.stream eq 0"}]}`
		case "intervals":
			return `"result":{"frames":3,"bytes":300}`
		case "follow":
			if call.Params["follow"] == "HTTP2" {
				return `"error":{"code":-12001,"message":"没有可以解密的内容"}`
			}
			if call.Params["follow"] == "HTTP" {
				return `"result":{"shost":"b","sport":"80","chost":"a","cport":"1","payloads":[]}`
			}
			if call.Params["follow"] == "TLS" {
				return `"result":{"shost":"b","sport":"80","chost":"a","cport":"1","payloads":[{"n":3,"d":"R0VU"}]}`
			}
			return `"error":{"code":1,"message":"不应继续尝试"}`
		}
		return `"result":{"status":"OK"}`
	})
	start := time.Unix(1790000000, 0)
	s.total, s.start, s.origin = 4, &start, &BrowseOrigin{Kind: "archive"}
	out, err := s.Conversation(t.Context(), start.Add(8900*time.Millisecond))
	if err != nil || out.Protocol != "TLS" || len(out.Segments) != 1 || out.Segments[0].Time != "9.0" || out.Origin.Kind != "archive" || len(out.Protocols) != 2 {
		t.Fatal("没有选择离事件最近且有内容的数据流", out, err)
	}
	for input, want := range map[[2]string]string{{"http", "TCP"}: "http.tcp.port", {"SIP", "tcp"}: "sip.tcp.port", {"dns", "udp"}: "dns.udp.port", {"未知", "tcp"}: ""} {
		if got := DecodeHint(input[0], input[1]); got != want {
			t.Error("端口设置名称不正确", input, got)
		}
	}
}
