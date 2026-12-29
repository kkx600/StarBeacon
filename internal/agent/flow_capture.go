package agent

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/flowmeter"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"golang.org/x/net/bpf"
	"golang.org/x/sync/errgroup"
)

type flowCapture struct {
	supervisor *CaptureSupervisor
	queue      *flowQueue
	wal        *WAL
	mu         sync.Mutex
	meters     map[string]*flowmeter.Meter
	evidence   map[string][]flowmeter.Evidence
}

func (c *flowCapture) attribute(raw, attribution json.RawMessage) {
	observation, ok := flowmeter.ReadEvidence(raw, attribution)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	name := observation.Interface
	if name == "" && len(c.meters) == 1 {
		for name = range c.meters {
			break
		}
	}
	if c.meters[name] != nil && len(c.evidence[name]) < 1<<16 {
		c.evidence[name] = append(c.evidence[name], observation)
	}
}

func (c *flowCapture) classify(name string, meter *flowmeter.Meter, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pending := c.evidence[name]
	left := pending[:0]
	for _, observation := range pending {
		if !meter.Classify(observation.Flow, observation.At, observation.Label) && now.Sub(observation.At) < 2*flowmeter.Interval {
			left = append(left, observation)
		}
	}
	c.evidence[name] = left
}

func (c *flowCapture) run(ctx context.Context) error {
	var digest string
	var stop context.CancelFunc
	var completed chan error
	defer func() {
		if stop != nil {
			stop()
			<-completed
		}
	}()
	for ctx.Err() == nil {
		state := c.supervisor.Snapshot()
		if completed != nil {
			select {
			case err := <-completed:
				stop, completed, digest = nil, nil, ""
				c.wal.setFailure("application_meter_capture_unavailable", err != nil)
				if !pause(ctx, flowmeter.Interval) {
					return nil
				}
			default:
			}
		}
		settings := state.AppliedSettings
		next := ""
		if settings != nil && settings.Promiscuous != nil && len(settings.Interfaces) > 0 {
			next = control.CaptureSettingsDigest(control.CaptureSettings(*settings))
		}
		if next != digest {
			if stop != nil {
				stop()
				<-completed
				stop, completed = nil, nil
			}
			digest = next
			if next != "" {
				run, cancel := context.WithCancel(ctx)
				stop, completed = cancel, make(chan error, 1)
				result := completed
				go func() { result <- c.capture(run, *settings) }()
			}
		}
		if !pause(ctx, 500*time.Millisecond) {
			return nil
		}
	}
	return nil
}

// meterSnapLength 是计量从每个报文读取的字节数，只需要到传输层报文头。内核不再复制正文，同样的缓冲能容纳更多报文。
const meterSnapLength = 512

func (c *flowCapture) capture(ctx context.Context, settings CaptureSettings) error {
	call, cancel := context.WithTimeout(ctx, 15*time.Second)
	filter, err := compileCaptureFilter(call, c.supervisor.Engine.Config, settings.BPFFilter, meterSnapLength)
	cancel()
	if err == nil && len(filter) == 0 {
		filter, err = bpf.Assemble([]bpf.Instruction{bpf.RetConstant{Val: meterSnapLength}})
	}
	if err != nil {
		return err
	}
	group, run := errgroup.WithContext(ctx)
	for _, name := range settings.Interfaces {
		group.Go(func() error {
			if !flowmeter.ValidInterface(name) {
				return flowmeter.ErrWindow
			}
			// 计量套接字与 Suricata 和原包记录器分别接收报文，不受原包落盘阻塞。
			source, _, err := packetarchive.OpenSource(name, *settings.Promiscuous, filter, hostBudget().MeterMiB)
			if err != nil {
				return err
			}
			defer source.Close()
			return c.captureSource(run, name, source)
		})
	}
	return group.Wait()
}

func (c *flowCapture) captureSource(ctx context.Context, name string, source packetarchive.PacketSource) error {
	meter := flowmeter.New(name, store.RandomID("meter_"))
	c.mu.Lock()
	c.meters[name] = meter
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.meters, name)
		delete(c.evidence, name)
		c.mu.Unlock()
	}()
	drop, _ := source.Drops()
	now := time.Now().UTC()
	meter.Coverage(now, drop)
	next := now.Truncate(flowmeter.Interval).Add(flowmeter.Interval)
	var pending []flowmeter.Window
	flush := func(at time.Time) {
		c.classify(name, meter, at)
		drops, _ := source.Drops()
		pending = append(pending, meter.Flush(at, drops)...)
		err := c.queue.save(pending)
		c.wal.setFailure("application_meter_queue_unavailable", err != nil)
		if err == nil || len(pending) > 256 {
			pending = nil
		}
	}
	defer func() {
		now := time.Now().UTC()
		meter.Limit(now)
		flush(now.Truncate(flowmeter.Interval).Add(flowmeter.Interval))
	}()
	for packets := 0; ctx.Err() == nil; packets++ {
		raw, info, vlan, err := source.Read()
		if err == nil {
			meter.Observe(raw, info.Length, vlan, info.Timestamp)
			// 报文连续到来时每 32 个核对一次时间；没有报文时读取会按时返回。
			if packets%32 != 0 {
				continue
			}
		} else if !errors.Is(err, packetarchive.ErrPollTimeout) {
			return err
		}
		if now = time.Now().UTC(); !now.Before(next.Add(100 * time.Millisecond)) {
			flush(now)
			c.wal.setFailure("application_meter_capture_unavailable", false)
			next = now.Truncate(flowmeter.Interval).Add(flowmeter.Interval)
		}
	}
	return nil
}

func (c *flowCapture) upload(ctx context.Context, client sensorv1.SensorServiceClient) error {
	backoff := time.Second
	for ctx.Err() == nil {
		id, value, err := c.queue.next()
		if err == nil && id == nil {
			if !pause(ctx, 200*time.Millisecond) {
				return nil
			}
			continue
		}
		if err == nil {
			err = c.send(ctx, client, id, value)
		}
		c.wal.setFailure("application_meter_upload_unavailable", err != nil)
		if err != nil {
			if !pause(ctx, backoff) {
				return nil
			}
			backoff = min(backoff*2, transport.RetryLimit)
		} else {
			backoff = time.Second
		}
	}
	return nil
}

func (c *flowCapture) send(ctx context.Context, client sensorv1.SensorServiceClient, id, value []byte) error {
	if len(id) != 72 || len(value) <= 8 {
		return flowmeter.ErrWindow
	}
	start := time.Unix(int64(uintValue(id[:8]))*5, 0)
	if start.Before(time.Now().Add(-180 * 24 * time.Hour)) {
		return c.queue.acknowledge(id, value)
	}
	call, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ack, err := client.UploadFlowMetrics(call, &sensorv1.FlowMetricWindow{WindowJson: value[8:]})
	if err != nil {
		return err
	}
	if ack.GetWindowId() != string(id[8:]) || ack.GetRevision() != int64(uintValue(value[:8])) {
		return flowmeter.ErrWindow
	}
	return c.queue.acknowledge(id, value)
}
