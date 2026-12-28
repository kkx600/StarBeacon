package platform

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/rulematch"
	"github.com/kkx600/StarBeacon/internal/store"
)

// 载入或筛选较慢时先返回处理中，由页面继续查询，不占用反向代理的读取时限。
const packetBrowseWait = 8 * time.Second

func (a *API) registerPacketBrowse(m *http.ServeMux) {
	guard := func(handler http.HandlerFunc) http.HandlerFunc {
		return a.Auth.Require(true, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if a.DB == nil || a.PacketBrowser == nil {
				httpapi.Fail(w, r, 503, "packet_browse_unavailable", "逐包查看需要新版离线解析环境，请联系管理员升级")
				return
			}
			handler(w, r)
		})
	}
	m.HandleFunc("GET /api/v1/packet-files/status", a.Auth.Require(true, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		httpapi.JSON(w, 200, map[string]bool{"available": a.PacketBrowser != nil})
	}))
	m.HandleFunc("GET /api/v1/packet-files/{kind}/{id}/frames", guard(a.browseFrames))
	m.HandleFunc("GET /api/v1/packet-files/{kind}/{id}/frames/{number}", guard(a.browseFrame))
	m.HandleFunc("GET /api/v1/packet-files/{kind}/{id}/stream", guard(a.browseStream))
	m.HandleFunc("GET /api/v1/packet-files/{kind}/{id}/conversation", guard(a.browseConversation))
}

func (a *API) browseFrames(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	skip, limit := 0, 200
	valid := browseQuery(query, "sha256", "filter", "skip", "limit") && browseNumber(query, "skip", 0, packetanalysis.MaxInputPackets, &skip) && browseNumber(query, "limit", 1, packetanalysis.MaxBrowsePageSize, &limit)
	if !valid {
		httpapi.Fail(w, r, 400, "invalid_packet_query", "查询条件无效")
		return
	}
	// 打开原包和更换条件时记录一次，翻页和选包不重复记录。
	operation := ""
	if skip == 0 {
		operation = "pcap.browse"
	}
	browse(a, w, r, operation, func(ctx context.Context, s *packetanalysis.BrowseSession) (packetanalysis.BrowsePage, error) {
		return s.Page(ctx, query.Get("filter"), skip, limit)
	})
}

func (a *API) browseFrame(w http.ResponseWriter, r *http.Request) {
	number, ok := packetOrdinal(r.PathValue("number"))
	if !ok || !browseQuery(r.URL.Query(), "sha256") {
		httpapi.Fail(w, r, 400, "invalid_packet_number", "数据包序号无效")
		return
	}
	browse(a, w, r, "", func(ctx context.Context, s *packetanalysis.BrowseSession) (packetanalysis.BrowseFrame, error) {
		return s.Frame(ctx, int(number))
	})
}

func (a *API) browseStream(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	stream := packetanalysis.BrowseStream{Protocol: query.Get("protocol"), Filter: query.Get("filter")}
	sub := 0
	if !browseQuery(query, "sha256", "protocol", "filter", "sub_stream") || stream.Protocol == "" || len(stream.Protocol) > 32 || stream.Filter == "" || !browseNumber(query, "sub_stream", 0, 1<<30, &sub) {
		httpapi.Fail(w, r, 400, "invalid_packet_query", "数据流条件无效")
		return
	}
	if query.Has("sub_stream") {
		stream.SubStream = &sub
	}
	browse(a, w, r, "pcap.follow", func(ctx context.Context, s *packetanalysis.BrowseSession) (packetanalysis.BrowseFollow, error) {
		return s.Follow(ctx, stream)
	})
}

// browseConversation 直接给出告警或流量记录所在会话的双向内容。
func (a *API) browseConversation(w http.ResponseWriter, r *http.Request) {
	if kind := r.PathValue("kind"); kind != "alert" && kind != "record" || !browseQuery(r.URL.Query(), "sha256") {
		httpapi.Fail(w, r, 400, "invalid_packet_query", "只有告警和流量记录可以直接还原会话")
		return
	}
	tenant, alert := httpapi.Principal(r).TenantID, r.PathValue("kind") == "alert"
	browse(a, w, r, "pcap.conversation", func(ctx context.Context, s *packetanalysis.BrowseSession) (alertConversation, error) {
		event := browsedEvent(ctx)
		talk, err := s.Conversation(ctx, event.At)
		out := alertConversation{Conversation: talk}
		if err != nil || !alert {
			return out, err
		}
		// 规则不可用时照常显示会话，只是不标出命中位置。
		if found, err := a.eventRule(ctx, tenant, event); err != nil {
			slog.Warn("告警规则读取失败，会话中不标出命中位置", "error", err)
		} else if found != nil {
			if rule, ok := rulematch.Parse(found.Rule.Text); ok {
				out.Hit = locateSession(rule, talk, event)
			}
		}
		return out, nil
	})
}

type eventKey struct{}

func browsedEvent(ctx context.Context) eventPackets {
	event, _ := ctx.Value(eventKey{}).(eventPackets)
	return event
}

func browseQuery(query url.Values, names ...string) bool {
	for name, values := range query {
		if len(values) != 1 || !slices.Contains(names, name) {
			return false
		}
	}
	return true
}

func browseNumber(query url.Values, name string, least, most int, out *int) bool {
	if !query.Has(name) {
		return true
	}
	value, err := strconv.Atoi(query.Get(name))
	*out = value
	return err == nil && value >= least && value <= most
}

func browse[T any](a *API, w http.ResponseWriter, r *http.Request, operation string, query func(context.Context, *packetanalysis.BrowseSession) (T, error)) {
	principal := httpapi.Principal(r)
	kind, id := r.PathValue("kind"), r.PathValue("id")
	var input packetanalysis.BrowseInput
	request := r.Context()
	var err error
	if kind == "alert" || kind == "record" {
		var event eventPackets
		input, event, err = a.eventBrowseInput(request, principal, kind, id, r.URL.Query().Get("sha256"))
		request = context.WithValue(request, eventKey{}, event)
	} else {
		var evidence store.FrozenPacketEvidence
		if evidence, err = a.DB.PacketFile(request, principal, kind, id); err == nil {
			input = a.browseInput(principal.TenantID, evidence)
		}
	}
	if err != nil {
		packetBrowseFailure(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(request, packetBrowseWait)
	defer cancel()
	out, err := a.PacketBrowser.Query(ctx, input, r.URL.RequestURI(), func(ctx context.Context, s *packetanalysis.BrowseSession) (any, error) {
		return query(ctx, s)
	})
	if err == nil && operation != "" {
		if err := a.DB.AuditPacketFile(r.Context(), principal, operation, kind+"/"+id, httpapi.RequestID(r)); err != nil {
			operationError(w, r, err)
			return
		}
	}
	if err == nil {
		httpapi.JSON(w, 200, out)
		return
	}
	if ctx.Err() != nil && r.Context().Err() == nil {
		httpapi.JSON(w, 202, map[string]bool{"loading": true})
		return
	}
	packetBrowseFailure(w, r, err)
}

func packetBrowseFailure(w http.ResponseWriter, r *http.Request, err error) {
	var filter *packetanalysis.FilterError
	switch {
	case errors.As(err, &filter):
		httpapi.Fail(w, r, 400, "invalid_packet_filter", filter.Error())
	case errors.Is(err, packetanalysis.ErrBrowseFrame), errors.Is(err, packetanalysis.ErrBrowseStream):
		httpapi.Fail(w, r, 404, "packet_not_found", err.Error())
	case errors.Is(err, errNoEventPackets):
		httpapi.Fail(w, r, 404, "event_packets_missing", err.Error())
	case errors.Is(err, store.ErrAlertIdentity), errors.Is(err, assessment.ErrInput):
		httpapi.Fail(w, r, 404, "not_found", "记录不存在，或与列表中的内容不一致")
	case errors.Is(err, packetanalysis.ErrBrowseBusy):
		httpapi.Fail(w, r, 429, "packet_browse_busy", err.Error())
	case errors.Is(err, packetarchive.ErrStorageFull):
		httpapi.Fail(w, r, 503, "packet_staging_full", "平台暂存空间不足，无法载入这份原包")
	case errors.Is(err, packetanalysis.ErrBrowseClosed), errors.Is(err, packetanalysis.ErrIsolation):
		httpapi.Fail(w, r, 503, "packet_browse_interrupted", "解析中断，可能是原包过大或条件过于复杂，请重试")
	default:
		packetAnalysisFailure(w, r, err)
	}
}

func (a *API) browseInput(tenant string, evidence store.FrozenPacketEvidence) packetanalysis.BrowseInput {
	source := evidence.Evidence
	input := packetanalysis.BrowseInput{Key: strings.Join([]string{tenant, source.Kind, source.ID, source.Version, source.RawSHA256, evidence.TLSKeyVersion}, "/"), Bytes: source.RawBytes}
	if evidence.TLSKeyVersion != "" && a.Vault != nil {
		input.Keys = func(ctx context.Context) ([]byte, error) { return a.DB.TLSKeys(ctx, tenant, a.Vault) }
		input.KeyCount = evidence.TLSKeys
	}
	input.Stage = func(ctx context.Context, file *os.File) error {
		return a.stagePacketEvidence(ctx, tenant, evidence, file)
	}
	if source.Kind == "archive" && evidence.Archive.ReadObject().Encoding.Schema == packetarchive.PackedSchema {
		input.Bytes *= 2
		input.Stage = func(ctx context.Context, file *os.File) error {
			packed, err := os.CreateTemp(a.PacketStaging, ".packet-browse-packed-")
			if err != nil {
				return err
			}
			defer packed.Close()
			defer os.Remove(packed.Name())
			if err := a.stagePacketEvidence(ctx, tenant, evidence, packed); err != nil {
				return err
			}
			return packetarchive.WriteCaptureOrder(ctx, packed, file)
		}
	}
	return input
}
