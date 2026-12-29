package store

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/syslogdata"
)

// 升级时当天的索引已经存在，继续使用事件标识，重投的批次才能被识别为重复。之后新建的索引改用时间开头的标识。
func TestDocumentIDFollowsTheIndex(t *testing.T) {
	const policy = "sb-retention-181d"
	at := time.Date(2026, 12, 29, 3, 4, 5, 0, time.UTC)
	for _, item := range []struct {
		stream       string
		exists, mark bool
		refresh      any
	}{{"context", false, true, "5s"}, {"logs", false, true, "5s"}, {"alerts", false, true, nil}, {"context", true, false, nil}, {"context", true, true, nil}, {"alerts", true, false, nil}} {
		t.Run(fmt.Sprintf("%s 已存在=%v 有标记=%v", item.stream, item.exists, item.mark), func(t *testing.T) {
			index, err := contract.EventIndexName(item.stream, 180, contract.PeriodDay, "2026-12-29")
			if err != nil {
				t.Fatal(err)
			}
			target, _ := contract.ParseEventIndex(index)
			template := templateForIndex(target)
			created, sent := map[string]any{}, ""
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Elastic-Product", "Elasticsearch")
				switch {
				case strings.HasPrefix(r.URL.Path, "/_index_template/"):
					fmt.Fprintf(w, `{"index_templates":[{"name":%q,"index_template":%s}]}`, template.name, template.body())
				case strings.HasPrefix(r.URL.Path, "/_ilm/policy/"):
					fmt.Fprintf(w, `{%q:{"policy":{"phases":{"delete":{"min_age":"181d","actions":{"delete":{}}}}}}}`, policy)
				case strings.HasSuffix(r.URL.Path, "/_bulk"):
					raw, _ := io.ReadAll(r.Body)
					var line struct {
						Create struct {
							ID string `json:"_id"`
						} `json:"create"`
					}
					_ = json.Unmarshal([]byte(strings.SplitN(string(raw), "\n", 2)[0]), &line)
					sent = line.Create.ID
					fmt.Fprintf(w, `{"items":[{"create":{"_id":%q,"status":201}}]}`, sent)
				case r.Method == http.MethodPut && item.exists:
					w.WriteHeader(400)
					fmt.Fprint(w, `{"error":{"type":"resource_already_exists_exception"}}`)
				case r.Method == http.MethodPut:
					_ = json.NewDecoder(r.Body).Decode(&created)
					fmt.Fprint(w, `{"acknowledged":true}`)
				default:
					var mapping map[string]any
					_ = json.Unmarshal([]byte(template.mapping), &mapping)
					aliases := map[string]any{}
					if item.mark {
						aliases[timedIndexAlias] = map[string]any{}
					}
					var settings any = map[string]any{"index": map[string]any{"lifecycle": map[string]any{"name": policy, "origination_date": fmt.Sprint(target.Start.UnixMilli())}}}
					if template.sortTime != "" {
						mapping["_data_stream_timestamp"] = map[string]any{"enabled": true}
						flat := template.settings()
						flat["index.lifecycle.name"], flat["index.lifecycle.origination_date"] = policy, fmt.Sprint(target.Start.UnixMilli())
						settings = flat
					}
					_ = json.NewEncoder(w).Encode(map[string]any{index: map[string]any{"mappings": mapping, "settings": settings, "aliases": aliases}})
				}
			}))
			defer server.Close()
			es, err := OpenES(server.URL, "")
			if err != nil {
				t.Fatal(err)
			}
			if err = es.EnsureIndex(t.Context(), index, "2026-12-29"); err != nil {
				t.Fatal(err)
			}
			if !item.exists {
				settings, _ := created["settings"].(map[string]any)
				aliases, _ := created["aliases"].(map[string]any)
				if settings["index.refresh_interval"] != item.refresh || aliases[timedIndexAlias] == nil {
					t.Error("新索引的刷新间隔或标记不符", settings, aliases)
				}
			}
			write := func(received time.Time) error {
				if item.stream == "logs" {
					return es.BulkLogs(t.Context(), index, []syslogdata.Document{{EventID: "event_owned", ReceivedAt: received, Record: syslogdata.Record{ObservedAt: at}}})[0]
				}
				return es.Bulk(t.Context(), index, []model.Alert{{EventID: "event_owned", Timestamp: at, ReceivedAt: received}})[0]
			}
			want := "event_owned"
			if item.mark {
				want = contract.DocumentID("event_owned", at)
			}
			// 重传时接收时间不同，文档标识必须相同。
			for _, received := range []time.Time{at.Add(time.Second), at.Add(time.Hour)} {
				if err := write(received); err != nil || sent != want {
					t.Error("文档标识不符", sent, want, err)
				}
			}
		})
	}
}
