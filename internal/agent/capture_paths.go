package agent

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/detectionquality"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	bolt "go.etcd.io/bbolt"
)

type capturePaths struct {
	run               *captureProcess
	pending, received time.Time
	previous, current detectionquality.PathSample
}

func (w *WAL) sampleCapturePaths(settings CaptureSettings, received time.Time) detectionquality.PathSample {
	var out detectionquality.PathSample
	if runtime.GOOS != "linux" || time.Since(received) > detectionquality.PathSampleSkew {
		return out
	}
	progress := map[string]packetarchive.CaptureProgress{}
	if p := w.packetArchives; p != nil {
		p.mu.Lock()
		if p.state.State == "capturing" {
			for name, capture := range p.progress {
				progress[name] = capture
			}
		}
		p.mu.Unlock()
	}
	digest := control.CaptureSettingsDigest(control.CaptureSettings(settings))
	for _, name := range settings.Interfaces {
		iface, err := net.InterfaceByName(name)
		if err != nil || iface.MTU < 1 || iface.MTU > 1<<20 || len(iface.HardwareAddr) != 6 {
			continue
		}
		path := filepath.Join("/sys/class/net", iface.Name, "statistics")
		row := detectionquality.InterfaceSample{Name: name, MAC: iface.HardwareAddr.String(), Index: iface.Index, MTU: iface.MTU,
			Packets: sysfsCounter(path, "rx_packets"), Bytes: sysfsCounter(path, "rx_bytes"), Dropped: sysfsCounter(path, "rx_dropped"),
			Missed: sysfsCounter(path, "rx_missed_errors"), Errors: sysfsCounter(path, "rx_errors")}
		if p, ok := progress[name]; ok && p.SettingsSHA256 == digest && p.State == "capturing" && !p.CountersAt.IsZero() {
			row.Recorder = &detectionquality.RecorderSample{RunID: p.RunID, At: p.CountersAt,
				Packets: &p.DurablePackets, Truncated: &p.DurableTruncated, Drops: p.SocketDrops}
		}
		out.Interfaces = append(out.Interfaces, row)
	}
	var delivery detectionquality.DeliverySample
	if err := w.DB.View(func(tx *bolt.Tx) error {
		m := tx.Bucket([]byte("meta"))
		delivery.AlertsWritten = uintValue(m.Get([]byte("alerts_sequence")))
		delivery.AlertsAccepted = uintValue(m.Get([]byte("alerts_confirmed")))
		delivery.ContextWritten = uintValue(m.Get([]byte("context_sequence")))
		delivery.ContextAccepted = uintValue(m.Get([]byte("context_confirmed")))
		return nil
	}); err == nil {
		out.Delivery = &delivery
	}
	out.At = time.Now().UTC()
	delay := out.At.Sub(received)
	if delay < -detectionquality.PathSampleSkew || delay > detectionquality.PathSampleSkew {
		return detectionquality.PathSample{}
	}
	return out
}

func sysfsCounter(path, name string) *uint64 {
	data, err := os.ReadFile(filepath.Join(path, name))
	if err != nil {
		return nil
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return nil
	}
	return &value
}

func readInterfaceRX(row *model.NetworkInterface) {
	if runtime.GOOS != "linux" || filepath.Base(row.Name) != row.Name || row.Loopback {
		return
	}
	path := filepath.Join("/sys/class/net", row.Name)
	if value := sysfsCounter(path, "carrier"); value != nil && *value <= 1 {
		up := *value == 1
		row.Carrier = &up
	}
	decimal := func(name string) *string {
		if v := sysfsCounter(filepath.Join(path, "statistics"), name); v != nil {
			s := strconv.FormatUint(*v, 10)
			return &s
		}
		return nil
	}
	row.RXPackets = decimal("rx_packets")
	row.RXDropped = decimal("rx_dropped")
	row.RXMissed = decimal("rx_missed_errors")
}
