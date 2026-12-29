// Package platform 编排平台 HTTP 功能，领域数据通过持久存储读取。
package platform

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/console"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/geoip"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/hosthealth"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/mcpserver"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/probepki"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/searchfilter"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/upgrade"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"
	"golang.org/x/sync/singleflight"
)

type API struct {
	DB                    *store.Postgres
	ES                    *store.Elasticsearch
	Redis                 *redis.Client
	Auth                  *httpapi.Auth
	Signer                ed25519.PrivateKey
	Wakeup                *control.Wakeup
	Samples               replay.Storage
	Packets               packetarchive.ObjectStorage
	ColdPackets           packetarchive.ObjectStorage
	PacketStaging         string
	PacketAnalysisEnabled bool
	PacketParser          *packetanalysis.Runner
	PacketKeyReferences   *packetanalysis.KeyReferences
	// PacketBrowser 为空时不提供逐包查看。
	PacketBrowser  *packetanalysis.Browser
	PacketBackend  string
	PacketPool     packetarchive.Pool
	SampleQuota    int64
	Vault          *secrets.Vault
	Outbound       outbound.Policy
	Jobs           *river.Client[pgx.Tx]
	JobsReady      func() bool
	MCP            *mcpserver.Server
	ReportRenderer *assistant.ReportRenderer
	OIDC           *governance.OIDC
	AuditArchive   *packetarchive.AuditObjects
	MCPBudgetClock func() time.Time
	Authority      probepki.Authority
	// Consoles 保存采集器的连接状态与管理通道。
	Consoles *console.Hub
	// Upgrades 是平台自身的升级入口，不是用部署脚本安装时为空。
	Upgrades       upgrade.Desk
	overviewFlight singleflight.Group
	ruleCatalogs   ruleCatalogs
	// GeoIP 为空时不显示归属地。
	GeoIP          *geoip.Database
	exportMu       sync.Mutex
	exportActive   map[string]bool
	decryptionBusy atomic.Bool
}

func (a *API) Handler() http.Handler {
	m := http.NewServeMux()
	a.Auth.Register(m, "/api/v1")
	a.registerGovernance(m)
	a.registerUpgrades(m)
	a.registerResponseDevices(m)
	a.registerResponseRequests(m)
	httpapi.Health(m, a.Ready)
	m.HandleFunc("GET /api/v1/sensors", a.Auth.Require(false, a.sensors))
	m.HandleFunc("POST /api/v1/addresses/resolve", a.Auth.Require(false, a.resolveAddresses))
	m.HandleFunc("PATCH /api/v1/sensors/{id}", a.Auth.Require(true, a.setSensor))
	m.HandleFunc("GET /api/v1/sensors/{id}/metrics", a.Auth.Require(false, a.sensorMetrics))
	m.HandleFunc("GET /api/v1/protocol-coverage", a.Auth.Require(false, a.protocolCoverage))
	m.HandleFunc("GET /api/v1/sensors/{id}/protocol-qualifications", a.Auth.Require(false, a.protocolQualifications))
	m.HandleFunc("POST /api/v1/sensors/{id}/protocol-qualifications", a.Auth.Require(true, a.recordProtocolQualification))
	m.HandleFunc("GET /api/v1/response-connectors", a.Auth.Require(true, a.responseConnectors))
	a.registerResponseDeviceScopes(m)
	a.registerResponsePlugins(m)
	a.registerPluginGeneration(m)
	a.registerGatewayBlocks(m)
	a.registerSyslog(m)
	a.registerSensorManagement(m)
	a.registerQualityEvents(m)
	a.registerProbeCertificates(m)
	a.registerProbeLifecycle(m)
	m.HandleFunc("POST /api/v1/alerts/search", a.Auth.Require(false, a.alerts))
	m.HandleFunc("GET /api/v1/alerts/{id}/explanation", a.Auth.Require(false, a.alertExplanation))
	a.registerSearchExports(m)
	m.HandleFunc("POST /api/v1/overview/asset-impact", a.Auth.Require(false, a.assetImpact))
	m.HandleFunc("POST /api/v1/overview/collection-anomalies", a.Auth.Require(false, a.overviewCollection))
	m.HandleFunc("POST /api/v1/overview/overdue-tasks", a.requireIncidentAccess(a.overviewOverdueTasks))
	m.HandleFunc("POST /api/v1/overview/incident-risk", a.Auth.Require(false, a.overviewRisk))
	m.HandleFunc("POST /api/v1/overview/group-risk", a.Auth.Require(false, a.overviewGroupRisk))
	m.HandleFunc("POST /api/v1/overview/group-risk/{source}", a.Auth.Require(false, a.overviewGroupRisk))
	m.HandleFunc("POST /api/v1/overview/group-operations", a.Auth.Require(false, a.groupStatistic(groupOperations)))
	m.HandleFunc("POST /api/v1/overview/group-operations/{source}", a.Auth.Require(false, a.groupStatistic(groupOperations)))
	m.HandleFunc("POST /api/v1/overview/group-alerts", a.Auth.Require(false, a.groupStatistic(groupAlerts)))
	m.HandleFunc("POST /api/v1/overview/group-alerts/{source}", a.Auth.Require(false, a.groupStatistic(groupAlerts)))
	m.HandleFunc("POST /api/v1/overview/group-asset-impact", a.Auth.Require(false, a.overviewGroupAssetImpact))
	m.HandleFunc("POST /api/v1/overview/group-asset-impact/{source}", a.Auth.Require(false, a.overviewGroupAssetImpact))
	m.HandleFunc("POST /api/v1/overview/coverage", a.Auth.Require(false, a.monitoringCoverage))
	m.HandleFunc("POST /api/v1/overview", a.Auth.Require(false, a.overview))
	m.HandleFunc("POST /api/v1/overview/origins", a.Auth.Require(false, a.overviewOrigins))
	m.HandleFunc("POST /api/v1/overview/attacks", a.Auth.Require(false, a.overviewAttacks))
	m.HandleFunc("GET /api/v1/search/fields", a.Auth.Require(false, a.searchFields))
	m.HandleFunc("POST /api/v1/search/validate", a.Auth.Require(false, a.validateFilter))
	m.HandleFunc("GET /api/v1/platform/health", a.Auth.Require(true, a.health))
	a.registerOperationalHealth(m)
	m.HandleFunc("GET /api/v1/audits/operations", a.Auth.RequireCapability(model.AuditReadAccess, a.audits))
	m.HandleFunc("GET /api/v1/audits/logins", a.Auth.RequireCapability(model.AuditReadAccess, a.loginAudits))
	a.registerTasks(m)
	a.registerRuleSync(m)
	a.registerRuleReleases(m)
	a.registerRuleSources(m)
	a.registerRuleRollouts(m)
	a.registerAlertAssessments(m)
	a.registerAlertTriage(m)
	a.registerIncidents(m)
	a.registerIncidentNotes(m)
	a.registerUsers(m)
	a.registerTraffic(m)
	a.registerApplicationRules(m)
	a.registerCorrelation(m)
	a.registerWatchlists(m)
	a.registerIntelligence(m)
	a.registerDecisionPolicies(m)
	a.registerDecisionAutomation(m)
	a.registerPlaybooks(m)
	a.registerSavedSearches(m)
	a.registerReplay(m)
	a.registerPacketArchives(m)
	a.registerPacketAnalysis(m)
	a.registerPacketBrowse(m)
	a.registerSensorConsole(m)
	a.registerTLSKeys(m)
	a.registerPacketRetention(m)
	a.registerInventory(m)
	a.registerDiscovery(m)
	a.registerNotifications(m)
	m.HandleFunc("POST /api/v1/pipeline-latency", a.Auth.Require(true, a.pipelineLatency))
	m.HandleFunc("GET /api/v1/pipeline-latency/{id}", a.Auth.Require(true, a.pipelineTrace))
	m.HandleFunc("POST /api/v1/pipeline-latency/{id}", a.Auth.Require(true, a.annotatePipelineTrace))
	a.registerModels(m)
	a.registerAnalysis(m)
	a.registerRuleGeneration(m)
	a.registerRetention(m)
	a.registerMCP(m)
	return m
}
func (a *API) searchFields(w http.ResponseWriter, r *http.Request) {
	httpapi.JSON(w, 200, map[string]any{"version": searchfilter.Version, "dataset": "alerts", "fields": searchfilter.Catalog()})
}
func (a *API) validateFilter(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Filter string `json:"filter"`
	}
	if e := httpapi.Decode(w, r, &input); e != nil {
		httpapi.Fail(w, r, 400, "invalid_request", "过滤表达式参数无效")
		return
	}
	_, e := searchfilter.Compile(input.Filter)
	if e != nil {
		var detail *searchfilter.Error
		if errors.As(e, &detail) {
			httpapi.JSON(w, 400, map[string]any{"code": "invalid_filter", "message": detail.Error(), "line": detail.Line, "column": detail.Column, "request_id": httpapi.RequestID(r)})
			return
		}
		httpapi.Fail(w, r, 400, "invalid_filter", e.Error())
		return
	}
	httpapi.JSON(w, 200, map[string]any{"valid": true, "version": searchfilter.Version, "dataset": "alerts"})
}
func (a *API) Ready(ctx context.Context) error {
	return errors.Join(checkDependencies(ctx, a.dependencyChecks())...)
}
func (a *API) sensors(w http.ResponseWriter, r *http.Request) {
	q, e := sensorQuery(r, false)
	if e != nil {
		sensorManagementFailure(w, r, e)
		return
	}
	if !a.sensorManagementReady(w, r) {
		return
	}
	result, e := a.DB.SensorDirectory(r.Context(), httpapi.Principal(r).TenantID, q)
	if e != nil {
		httpapi.Fail(w, r, 503, "storage_unavailable", "暂时无法读取探针")
		return
	}
	for i := range result.Items {
		item := &result.Items[i]
		if link := a.Consoles.Link(httpapi.Principal(r).TenantID, item.ID); link != nil && link.RegistrationID == item.RegistrationID {
			item.Connection = link
		}
		tunnel := a.Consoles.Tunnel(httpapi.Principal(r).TenantID, item.ID)
		item.Console = item.Active && tunnel != nil && tunnel.RegistrationID == item.RegistrationID
	}
	httpapi.JSON(w, 200, result)
}
func (a *API) setSensor(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Active *bool `json:"active"`
	}
	if e := httpapi.Decode(w, r, &input); e != nil || input.Active == nil {
		httpapi.Fail(w, r, 400, "invalid_request", "需要提供探针启用状态")
		return
	}
	e := a.DB.SetSensorActive(r.Context(), httpapi.Principal(r), r.PathValue("id"), *input.Active, httpapi.RequestID(r))
	if errors.Is(e, pgx.ErrNoRows) {
		httpapi.Fail(w, r, 404, "not_found", "探针不存在或不可访问")
		return
	}
	if e != nil {
		httpapi.Fail(w, r, 503, "storage_unavailable", "暂时无法保存探针状态")
		return
	}
	httpapi.JSON(w, 200, map[string]bool{"ok": true})
}
func (a *API) alerts(w http.ResponseWriter, r *http.Request) {
	var q model.SearchRequest
	if e := httpapi.Decode(w, r, &q); e != nil {
		httpapi.Fail(w, r, 400, "invalid_request", e.Error())
		return
	}
	if e := store.ValidateSearch(&q); e != nil {
		httpapi.Fail(w, r, 400, "invalid_search", e.Error())
		return
	}
	u := httpapi.Principal(r)
	v, e := a.SearchAlerts(r.Context(), u, q)
	if !a.auditRead(w, r, "search.query.alerts", httpapi.RequestID(r), e) {
		return
	}
	if e != nil {
		alertSearchFailure(w, r, e)
		return
	}
	httpapi.JSON(w, 200, v)
}

func (a *API) SearchAlerts(ctx context.Context, u model.Principal, q model.SearchRequest) (model.SearchResult, error) {
	if err := store.ValidateSearch(&q); err != nil {
		return model.SearchResult{}, err
	}
	if a.ES == nil {
		return model.SearchResult{}, errors.New("检索服务异常，请稍后重试")
	}
	if err := a.prepareAlertWorkflow(ctx, u, &q); err != nil {
		return model.SearchResult{}, err
	}
	var result model.SearchResult
	var err error
	if group := u.AssetScope(); group != "" {
		if a.DB == nil {
			return result, governance.ErrDenied
		}
		scope, scopeErr := a.DB.AssetObservationScope(ctx, u.TenantID, group)
		if scopeErr != nil {
			return result, scopeErr
		}
		result, err = a.ES.SearchScoped(ctx, u.TenantID, q, scope)
	} else {
		result, err = a.ES.Search(ctx, u.TenantID, q)
	}
	if err == nil && (q.IncludeWorkflow || q.FiltersWorkflow()) {
		err = a.DB.AnnotateAlertWorkflow(ctx, u, q, result.Items)
		if err != nil {
			return model.SearchResult{}, err
		}
	}
	if !u.HasAccess(model.EvidenceAccess) {
		for i := range result.Items {
			result.Items[i].Event.Original = ""
		}
	}
	return result, err
}
func (a *API) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	// 资源读取和依赖探测共享观测窗口，单个存储超时不会使其他依赖误报。
	runtime := hosthealth.Read(ctx)
	results := checkDependencies(ctx, a.dependencyChecks())
	states := map[string]string{}
	for i, name := range []string{"postgresql", "redis", "elasticsearch"} {
		states[name] = "ready"
		if results[i] != nil {
			states[name] = "unavailable"
		}
	}
	body := map[string]any{"services": states, "observed_at": time.Now().UTC(), "runtime": runtime}
	// 原包存储由全部租户共享：容量为部署存储，原包数量与最早时间只统计当前租户。
	if a.Packets != nil && a.DB != nil {
		if storage, err := a.DB.PacketStorageStatus(ctx, httpapi.Principal(r), a.PacketBackend, a.Packets, a.PacketPool, a.ColdPackets != nil); err == nil {
			body["packet_storage"] = storage
		} else {
			states["packet_storage"] = "unavailable"
		}
	}
	httpapi.JSON(w, 200, body)
}
