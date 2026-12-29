//go:build integration

package integration

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/syslogdata"
)

// 用户输入的往往是名称的一部分，不会照分词的边界输入。
func TestKeywordsMatchPartsOfNamesAndMessages(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, es.EnsurePolicy(ctx))
	tenant := store.RandomID("it_words_")
	t.Cleanup(func() { deleteTenantEvents(t, es, tenant) })
	at := time.Now().UTC().Truncate(time.Hour)
	day := at.Format("2006-01-02")
	alerts, logs := sharedEventIndex(t, "alerts", day), sharedEventIndex(t, "logs", day)
	require(t, es.EnsureIndex(ctx, alerts, day))
	require(t, es.EnsureIndex(ctx, logs, day))
	names := []string{"ET WEB_SERVER ThinkPHP RCE Attempt (CVE-2021-44228)", "Apache Log4j2 远程代码执行漏洞攻击", "SQL Injection attempt via UNION SELECT 100% *", "超长名称 " + strings.Repeat("填充", 300) + " Webshell"}
	messages := []string{"Failed password for root from 192.0.2.7 port 22 ssh2", "Accepted publickey for deploy from 192.0.2.8", "防火墙访问拒绝 policy_id=12"}
	var events []model.Alert
	for i, name := range names {
		item := model.Alert{SchemaVersion: "alert.v1", EventID: fmt.Sprintf("%s_a%d", tenant, i), TenantID: tenant, SensorID: "sensor_words", Timestamp: at, ObservedAt: at, ReceivedAt: at, RawSHA256: control.Digest([]byte(name)), Severity: "low"}
		item.Event.Kind, item.Event.Dataset, item.Rule.ID, item.Rule.Name = "alert", "suricata.alert", strconv.Itoa(1000001+i), name
		events = append(events, item)
	}
	var documents []syslogdata.Document
	for i, message := range messages {
		raw := []byte("<134>1 " + at.Format(time.RFC3339) + " host sshd 811 - - " + message)
		record := syslogdata.Record{SchemaVersion: syslogdata.Schema, SourceEpoch: "epoch", SourceSequence: strconv.Itoa(i + 1), ObservedAt: at, RawBase64: base64.StdEncoding.EncodeToString(raw), RawSHA256: syslogdata.Hash(raw), Peer: syslogdata.Peer{IP: "192.0.2.1", Port: 514},
			Binding: syslogdata.ReceiverBinding{SourceID: "source", SourceName: "来源", NetworkDomain: "network", Format: "rfc5424", Transport: "tcp", ConfigSHA256: syslogdata.Hash([]byte("config"))}}
		documents = append(documents, syslogdata.Document{SchemaVersion: "syslog.index.v1", EventID: contract.SyslogEventID(tenant, "registration", "source", "epoch", uint64(i+1)), TenantID: tenant, SensorID: "sensor_words", RegistrationID: "registration", Sequence: strconv.Itoa(i + 1), PayloadSHA256: syslogdata.Hash(raw), Partition: day, ReceivedAt: at, Record: record, Parsed: syslogdata.Parse(record, raw)})
	}
	for _, err := range append(es.Bulk(ctx, alerts, events), es.BulkLogs(ctx, logs, documents)...) {
		require(t, err)
	}
	refresh, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(alerts, logs), es.API.Indices.Refresh.WithContext(ctx))
	require(t, err)
	require(t, refresh.Body.Close())
	for _, tc := range []struct {
		keyword string
		want    []int
	}{
		{"server", []int{0}}, {"inject", []int{2}}, {"union sql", []int{2}}, {"44228", []int{0}}, {"代码执行", []int{1}}, {"log4j 漏洞", []int{1}},
		{"100%", []int{2}}, {"*", []int{2}}, {"webshell", []int{3}}, {"union 漏洞", nil}, {"attempt", []int{0, 2}},
	} {
		page, err := es.Search(ctx, tenant, model.SearchRequest{Start: at.Add(-time.Hour), End: at.Add(time.Hour), Page: 1, PageSize: 20, Keyword: tc.keyword})
		require(t, err)
		var got []int
		for _, item := range page.Items {
			got = append(got, slices.Index(names, item.Rule.Name))
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("告警名称检索 %q 得到 %v，应为 %v", tc.keyword, got, tc.want)
		}
	}
	for _, tc := range []struct {
		keyword string
		want    []int
	}{{"fail root", []int{0}}, {"root failed", []int{0}}, {"192.0.2", []int{0, 1}}, {"访问拒绝", []int{2}}, {"防火墙 policy", []int{2}}, {"fail deploy", nil}} {
		page, err := es.SearchLogs(ctx, tenant, syslogdata.SearchQuery{Start: at.Add(-time.Hour), End: at.Add(time.Hour), Limit: 20, Keyword: tc.keyword})
		require(t, err)
		var got []int
		for _, item := range page.Items {
			got = append(got, slices.Index(messages, item.Parsed.Message))
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("日志检索 %q 得到 %v，应为 %v", tc.keyword, got, tc.want)
		}
	}
}
