package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/config"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/datasource"
	"github.com/kkx600/StarBeacon/internal/flowmeter"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
	"github.com/kkx600/StarBeacon/internal/hostmetrics"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/probepki"
	"github.com/kkx600/StarBeacon/internal/replay"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/upgrade"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// uploadInterval 让非告警数据稍作积累再上报。探针较多而单台流量较小时，零散批次会成倍增加平台的写入次数。
// 告警立即上报；批次较满说明有积压，连续上报。
func uploadInterval(batch *sensorv1.EventBatch) time.Duration {
	if batch.StreamId == "alerts" || len(batch.Records) >= contract.MaxBatchRecords/2 || proto.Size(batch) >= 512<<10 {
		return 0
	}
	return 500 * time.Millisecond
}

// uploadWindow 是同一数据流同时等待确认的批次数。往返较慢或平台写入较慢时，逐批等待跟不上高流量。
// 1 Gbit/s 的流量每秒约有 6,000 条记录，平台繁忙时一批要等 0.2 至 1 秒，12 批才能跟上。没有积压时每半秒只发一批，不受影响。
// 告警和日志数量少，按顺序逐批发送。
func uploadWindow(streamID string) int {
	if streamID == "context" {
		return 12
	}
	return 1
}

// deliver 发送一批并在平台确认后从本地删除。wait 大于 0 表示平台要求其中一个来源稍后再发。
func deliver(ctx context.Context, client sensorv1.SensorServiceClient, wal *WAL, b *sensorv1.EventBatch) (source datasource.Key, wait time.Duration, err error) {
	call, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if b.StreamId == "logs" && b.RouteToken == "" {
		route, err := client.GetRoute(call, &sensorv1.RouteRequest{StreamId: b.StreamId})
		if err != nil {
			return source, 0, err
		}
		if route.TenantId != wal.TenantID || route.StreamId != b.StreamId || route.Token == "" || route.ExpiresAt == nil || !route.ExpiresAt.AsTime().After(time.Now()) {
			return source, 0, fmt.Errorf("日志路由身份无效")
		}
		if err := wal.BindSyslogRoute(b, route.Token); err != nil {
			return source, 0, err
		}
	}
	stream, err := client.UploadEvents(call)
	if err != nil {
		return source, 0, err
	}
	defer func() { _ = stream.CloseSend() }()
	// 发送失败的真正原因由接收端返回。
	if err = stream.Send(b); err == nil || errors.Is(err, io.EOF) {
		var ack *sensorv1.IngestAck
		if ack, err = stream.Recv(); err == nil {
			err = wal.Confirm(b, ack)
		}
	}
	if status.Code(err) == codes.ResourceExhausted {
		source, wait = sourceWait(stream.Trailer(), b)
	}
	return source, wait, err
}

func upload(ctx context.Context, client sensorv1.SensorServiceClient, wal *WAL, streamID string) {
	type outcome struct {
		source datasource.Key
		wait   time.Duration
		err    error
	}
	window := uploadWindow(streamID)
	results := make(chan outcome, window)
	inflight := 0
	defer func() {
		for ; inflight > 0; inflight-- {
			<-results
		}
	}()
	backoff := time.Second
	delayed := map[datasource.Key]time.Time{}
	// after 是已经读出的最后序号。rewind 表示要从最早的未确认记录重新读取，须等在途批次全部结束，避免同一记录重复发送。
	var after uint64
	rewind := false
	ready := time.Now()
	for ctx.Err() == nil {
		for key, until := range delayed {
			if !time.Now().Before(until) {
				delete(delayed, key)
				rewind = true
			}
		}
		if rewind && inflight == 0 {
			after, rewind = 0, false
		}
		fail := func(err error) {
			slog.Warn("事件上报待重试", "stream", streamID, "error", err)
			wal.setFailure("upload_"+streamID+"_unavailable", true)
			ready = time.Now().Add(backoff + time.Duration(rand.Int64N(int64(backoff/2))))
			backoff, rewind = min(backoff*2, transport.RetryLimit), true
		}
		for !rewind && inflight < window && !time.Now().Before(ready) {
			b, through, err := wal.nextEligible(streamID, after, delayed)
			if err != nil {
				fail(err)
				break
			}
			if b == nil {
				after, ready = through, time.Now().Add(200*time.Millisecond)
				break
			}
			after = b.Records[len(b.Records)-1].Sequence
			// 数据不多时合并发送，不为零散事件反复提交。
			ready = time.Now().Add(uploadInterval(b))
			inflight++
			go func() {
				source, wait, err := deliver(ctx, client, wal, b)
				results <- outcome{source, wait, err}
			}()
		}
		var timer <-chan time.Time
		if inflight < window && (!rewind || inflight == 0) {
			timer = time.After(time.Until(ready))
		}
		select {
		case done := <-results:
			inflight--
			switch {
			case done.wait > 0 && len(delayed) < 500:
				delayed[done.source], rewind = time.Now().Add(done.wait), true
			case done.err != nil:
				fail(done.err)
			case !rewind:
				backoff = time.Second
				wal.setFailure("upload_"+streamID+"_unavailable", false)
			}
		case <-timer:
		case <-ctx.Done():
			return
		}
	}
}

func sourceWait(trailer metadata.MD, batch *sensorv1.EventBatch) (datasource.Key, time.Duration) {
	kind, identity, reason := trailer.Get("sb-source-kind"), trailer.Get("sb-source-key"), trailer.Get("sb-source-reason")
	if len(kind) != 1 || len(identity) != 1 || len(reason) != 1 {
		return datasource.Key{}, 0
	}
	key := datasource.Key{Kind: kind[0], SourceKey: identity[0]}
	if !key.Valid() {
		return datasource.Key{}, 0
	}
	for _, record := range batch.Records {
		if datasource.RecordKey(record) == key {
			switch reason[0] {
			case "quota":
				return key, time.Second
			case "paused", "binding":
				return key, 5 * time.Second
			}
			break
		}
	}
	return datasource.Key{}, 0
}
func Run(ctx context.Context, c config.Config) error {
	if os.Getenv("GOMAXPROCS") == "" {
		// 压缩原包会占满 Go 的全部执行位，抓包循环每次写完都要重新排队，1 Gbit/s 时越落越远，直到内核缓冲溢出。
		// 执行位多于处理器后由操作系统分配时间，占用少的抓包线程总能及时得到处理器。
		runtime.GOMAXPROCS(2 * runtime.GOMAXPROCS(0))
	}
	var identity *probepki.Local
	if c.IdentityDir != "" {
		var err error
		identity, err = probepki.OpenLocal(c.IdentityDir, c.IdentityRoot, transport.SensorIdentity{TenantID: c.TenantID, SensorID: c.SensorID, RegistrationID: c.RegistrationID})
		if err != nil {
			return err
		}
		defer identity.Close()
		if identity.Status().Fingerprint == "" {
			return fmt.Errorf("探针尚未完成 CSR 注册")
		}
	}
	wal, e := OpenWAL(c.StatePath, c.TenantID, c.SensorID, c.RegistrationID, c.WALBytes)
	if e != nil {
		return e
	}
	defer wal.Close()
	group, run := errgroup.WithContext(ctx)
	inputRun, stopInputs := context.WithCancel(run)
	defer stopInputs()
	inputsDone := make(chan struct{})
	var inputWorkers sync.WaitGroup
	startInput := func(worker func(context.Context) error) {
		inputWorkers.Add(1)
		group.Go(func() error {
			defer inputWorkers.Done()
			return worker(inputRun)
		})
	}
	if identity != nil {
		wal.certificateStatus = identity.Status
		defaults, err := identity.CaptureDefaults()
		if err != nil {
			return err
		}
		if defaults != nil {
			if !c.CaptureManaged {
				return errors.New("迁移探针需要启用托管采集")
			}
			if err := wal.seedCaptureDefaults(ctx, *defaults); err != nil {
				return err
			}
		}
	}
	publicKey, e := control.PublicKey(c.CommandPublicKey)
	if e != nil {
		return e
	}
	engine := &Engine{Config: c, WAL: wal}
	wal.hostMetrics = &hostmetrics.Collector{Path: c.StatePath, Engine: func() int {
		if engine.Capture == nil {
			return 0
		}
		return engine.Capture.Snapshot().PID
	}}
	drain, e := openProbeDrain(wal, stopInputs, inputsDone)
	if e != nil {
		return e
	}
	if identity != nil && c.CaptureManaged {
		engine.Drain = drain
	} else if drain.active() {
		return control.ErrProbeDrain
	}
	engine.Applications, e = NewApplicationService(wal)
	if e != nil {
		// 附加分类不可用不应停止基础采集；保留损坏配置供核对，不宣称空快照已生效。
		engine.Applications = nil
		wal.setFailure("application_state_unavailable", true)
		slog.Error("应用规则状态无法核对，协议数据继续按原始记录上报", "error", e)
	}
	if engine.Applications != nil {
		wal.applicationState = func() json.RawMessage {
			raw, _ := json.Marshal(engine.Applications.Snapshot())
			return raw
		}
	}
	if len(publicKey) > 0 {
		engine.GatewayBlock = gatewayblock.NewService(c.GatewayBlockFile)
		if engine.GatewayBlock != nil {
			wal.gatewayBlockHealth = engine.GatewayBlock.Health
		}
	}
	// 允许平台远程管理时，联动设备也可以由平台集中配置，不要求本机文件。
	managedDevices := c.AllowConsole && len(publicKey) > 0
	if c.ResponseConnectorsFile != "" || c.ResponsePluginBindings != "" || managedDevices {
		engine.Response, e = NewResponseService(wal, c.ResponseConnectorsFile, c.PlatformAddr, c.IngestAddr)
		if e != nil {
			return e
		}
		defer engine.Response.Close()
		wal.responseHealth = engine.Response.Health
		wal.responseConfigCheck = engine.Response.CheckConfiguration
	}
	if c.ResponsePluginBindings != "" || managedDevices {
		engine.Plugins, e = NewPluginService(wal, c.ResponsePluginBindings, "", c.ResponseScriptBwrap, publicKey, c.PlatformAddr, c.IngestAddr)
		if e != nil {
			return e
		}
		defer engine.Plugins.Close()
		wal.pluginBindings = engine.Plugins.Bindings
		if e = engine.Response.connectPlugins(engine.Plugins); e != nil {
			return e
		}
	}
	if managedDevices {
		if e = engine.Response.EnableManaged(filepath.Join(filepath.Dir(c.StatePath), "response-devices")); e != nil {
			return fmt.Errorf("恢复平台配置的联动设备：%w", e)
		}
		wal.EnableManagedDevices(engine.Response)
	}
	var syslog *SyslogService
	if c.SyslogSourcesFile != "" {
		syslog, e = NewSyslogService(wal, c.SyslogSourcesFile)
		if e != nil {
			return e
		}
		wal.syslogHealth = syslog.Health
	}
	var capture *CaptureSupervisor
	var packets *PacketArchiveController
	if c.CaptureManaged {
		capture, e = NewCaptureSupervisor(engine)
		if e != nil {
			return e
		}
		defer func() {
			stop, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			capture.Close(stop)
		}()
		if c.PacketCapture {
			packets, e = NewPacketArchiveController(c, wal, capture)
			if e != nil {
				return e
			}
			wal.packetArchives = packets
			packets.Start(inputRun)
			defer packets.Close()
		}
		c = engine.Config
		wal.captureSnapshot = capture.Snapshot
	}
	tasks, e := NewTaskManager(wal, publicKey, engine)
	if e != nil {
		return e
	}
	tasks.RetentionDays = c.TaskRetentionDays
	storage, e := replay.NewLocal(c.ReplayDir, c.ReplayBytes)
	if e != nil {
		return e
	}
	samples := &ReplayService{WAL: wal, Storage: storage, Tasks: tasks, Engine: engine, RetentionDays: c.ReplayRetentionDays}
	engine.LocalReplay = samples
	tasks.Replay = samples
	tasks.Capture = capture
	tasks.Plugins = engine.Plugins
	wal.registeredRulesAvailable = c.SuricataRulesPath != ""
	wal.registeredRulesPath = c.SuricataRulesPath
	protocols := &ProtocolInspector{Engine: engine}
	wal.protocolSnapshot = protocols.Snapshot
	monitor := &EngineMonitor{Engine: engine}
	wal.engineSnapshot = monitor.Snapshot
	if len(publicKey) > 0 {
		wal.taskCapabilities = engine.Capabilities()
		wal.capabilities = engine.Capabilities
		wal.commandSignerSHA256 = control.Digest(publicKey)
	}
	tlsConfig, e := transport.TLS(c.TLSCA, c.TLSCert, c.TLSKey, false)
	if e != nil {
		return e
	}
	if identity != nil {
		tlsConfig.Certificates = nil
		tlsConfig.GetClientCertificate = identity.ClientCertificate
	}
	rawData, e := transport.Dial(c.IngestAddr, tlsConfig, 4*1024*1024)
	if e != nil {
		return e
	}
	data := transport.NewRotatingConn(rawData)
	defer data.Close()
	rawControl, e := transport.Dial(c.PlatformAddr, tlsConfig.Clone(), 4*1024*1024)
	if e != nil {
		return e
	}
	controlConnection := transport.NewRotatingConn(rawControl)
	defer controlConnection.Close()
	var packetConnection *transport.RotatingConn
	if packets != nil {
		var rawPacket *grpc.ClientConn
		rawPacket, e = transport.Dial(c.PlatformAddr, tlsConfig.Clone(), 1024*1024)
		if e != nil {
			return e
		}
		packetConnection = transport.NewRotatingConn(rawPacket)
		defer packetConnection.Close()
	}
	// 管理通道单独使用一条连接，下载原包等较大的响应不影响心跳和任务。
	var consoleConnection *transport.RotatingConn
	if c.AllowConsole && len(publicKey) > 0 {
		rawConsole, e := transport.Dial(c.PlatformAddr, tlsConfig.Clone(), 1024*1024)
		if e != nil {
			return e
		}
		consoleConnection = transport.NewRotatingConn(rawConsole)
		defer consoleConnection.Close()
	}
	engine.ReplayClient = sensorv1.NewSensorServiceClient(controlConnection)
	client := sensorv1.NewSensorServiceClient(data)
	var meter *flowCapture
	if capture != nil {
		queue, err := openFlowQueue(c.StatePath+".application-metrics", wal.RegistrationID)
		if err != nil {
			wal.setFailure("application_meter_queue_unavailable", true)
			slog.Error("应用计量队列无法打开", "error", err)
		} else {
			defer queue.db.Close()
			meter = &flowCapture{supervisor: capture, queue: queue, wal: wal, meters: make(map[string]*flowmeter.Meter), evidence: make(map[string][]flowmeter.Evidence)}
		}
	}
	if engine.Drain != nil {
		drain.packets, drain.meter, drain.everMeter = packets, meter, true
		wal.probeDrain = func() *control.ProbeDrainStatus { return drain.status(capture) }
	}
	var routeMu sync.Mutex
	routes := map[string]*sensorv1.Route{}
	reader := &EVEReader{WAL: wal, Path: c.EVEPath, Route: func(ctx context.Context, stream string) (string, error) {
		routeMu.Lock()
		defer routeMu.Unlock()
		day := time.Now().UTC().Format("2006-01-02")
		if r := routes[stream]; r != nil && r.Partition == day && r.ExpiresAt.AsTime().After(time.Now()) {
			return r.Token, nil
		}
		call, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		r, e := client.GetRoute(call, &sensorv1.RouteRequest{StreamId: stream})
		if e != nil {
			return "", e
		}
		if r.TenantId != c.TenantID || r.StreamId != stream {
			return "", context.Canceled
		}
		routes[stream] = r
		return r.Token, nil
	}}
	if engine.Applications != nil {
		reader.Attribute = func(raw []byte, observed time.Time) (json.RawMessage, error) {
			attribution, err := engine.Applications.Attribute(raw, observed)
			if err == nil && meter != nil {
				meter.attribute(raw, attribution)
			}
			return attribution, err
		}
	}
	pressure := &overload{wal: wal, capture: capture}
	reader.Overloaded, reader.Skipped = pressure.Active, func(n int) { pressure.skipped.Add(int64(n)) }
	if capture != nil {
		reader.CanSwitch = capture.CanSwitchSource
		reader.ObserveStats = capture.ObserveStats
	}
	defer reader.Close()
	local, e := NewLocalIdentity(wal, c.LocalPassword)
	if e != nil {
		return e
	}
	auth := httpapi.NewAuth(local, nil, c.AllowedOrigin, c.CookieName, c.Mode == "production")
	wal.EnableUpgrades(upgrade.Desk{Inbox: c.UpgradeInbox, Report: c.UpgradeReport, PublicKey: c.UpgradePublicKey})
	if syslog != nil {
		startInput(syslog.Run)
	}
	if identity != nil {
		group.Go(func() error {
			return runCertificateRenewal(run, c, identity, tlsConfig, wal, data, controlConnection, packetConnection, consoleConnection)
		})
	}
	group.Go(func() error { protocols.Run(run); return nil })
	group.Go(func() error { monitor.Run(run); return nil })
	if engine.Response != nil {
		group.Go(func() error { return engine.Response.Run(run) })
	}
	if engine.Plugins != nil {
		startInput(func(input context.Context) error { return engine.Plugins.Run(input, reader.Route) })
	}
	if packets != nil {
		group.Go(func() error { return packets.Upload(run, sensorv1.NewSensorServiceClient(packetConnection)) })
	}
	// 引擎装载全部规则可能需要一分钟以上。心跳、日志接收、原包和本地管理不等它，任务在引擎启动和规则恢复之后执行。
	engineReady := make(chan struct{})
	group.Go(func() error {
		if capture != nil {
			// 启动失败后会再做一次装载检查，两次都随规则量增加。
			start, stop := context.WithTimeout(run, 20*time.Second+2*ruleFileTime(engine.Config.SuricataRulesPath))
			capture.Start(start)
			stop()
		}
		recovery, stop := context.WithTimeout(run, 40*time.Second+3*ruleFileTime(engine.Config.SuricataRulesPath))
		err := engine.Recover(recovery)
		stop()
		if run.Err() != nil {
			return nil
		}
		// 保留待核实事务和写入互斥，允许平台继续取得心跳并下发签名核实任务。
		if err != nil && !errors.Is(err, errRuleReconcileRequired) && !errors.Is(err, errPreviousExpired) {
			return fmt.Errorf("规则恢复未完成: %w", err)
		}
		close(engineReady)
		if capture != nil {
			return capture.Run(run)
		}
		return nil
	})
	if meter != nil {
		startInput(meter.run)
		group.Go(func() error { return meter.upload(run, client) })
	}
	group.Go(func() error { wal.hostMetrics.Run(run, os.Getpid()); return nil })
	go func() {
		inputWorkers.Wait()
		close(inputsDone)
	}()
	group.Go(func() error {
		last := ""
		for run.Err() == nil {
			before := reader.source
			e := reader.Poll(run)
			wal.setFailure("eve_source_unavailable", e != nil)
			if e != nil && e.Error() != last {
				slog.Warn("EVE 读取等待恢复", "error", e)
				last = e.Error()
			} else if e == nil {
				last = ""
			}
			if e == nil && reader.source != before {
				continue
			}
			if !pause(run, 200*time.Millisecond) {
				break
			}
		}
		return nil
	})
	for _, stream := range []string{"alerts", "context", "logs"} {
		group.Go(func() error { upload(run, client, wal, stream); return nil })
	}
	group.Go(func() error {
		select {
		case <-run.Done():
			return nil
		case <-engineReady:
			return tasks.Run(run)
		}
	})
	group.Go(func() error {
		return tasks.RunRetention(run)
	})
	group.Go(func() error {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-run.Done():
				return nil
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(run, 10*time.Second)
				e := samples.Sweep(ctx)
				cancel()
				if e != nil && run.Err() == nil {
					slog.Warn("本地重放样本清理未完成")
				}
			}
		}
	})
	group.Go(func() error {
		return controlLoop(run, sensorv1.NewSensorServiceClient(controlConnection), wal, tasks, c)
	})
	if consoleConnection != nil {
		group.Go(func() error {
			return serveConsole(run, sensorv1.NewSensorServiceClient(consoleConnection), ConsoleHandler(wal, publicKey, c.StatePath, tasks))
		})
	}
	group.Go(func() error {
		cert, key := "", ""
		if c.Mode == "production" {
			cert, key = c.TLSCert, c.TLSKey
			if c.HTTPTLSCert != "" {
				cert, key = c.HTTPTLSCert, c.HTTPTLSKey
			}
		}
		return httpapi.Serve(run, c.HTTPAddr, LocalHandler(wal, auth, c.StatePath, tasks), cert, key, c.HTTPClientIPs)
	})
	return group.Wait()
}
