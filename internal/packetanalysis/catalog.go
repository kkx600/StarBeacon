package packetanalysis

import (
	"bytes"
	"context"
	"io"
	"maps"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const maxNativeCatalog = 1 << 20

type ProtocolCatalog struct {
	State      string            `json:"state"`
	Version    string            `json:"engine_version,omitempty"`
	ObservedAt *time.Time        `json:"observed_at,omitempty"`
	SHA256     string            `json:"catalog_sha256,omitempty"`
	Protocols  map[string]string `json:"protocols,omitempty"`
}

func (c ProtocolCatalog) clone() ProtocolCatalog {
	c.Protocols = maps.Clone(c.Protocols)
	if c.ObservedAt != nil {
		value := *c.ObservedAt
		c.ObservedAt = &value
	}
	return c
}

var tsharkProtocolName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,96}$`)

func readNativeCatalog(data []byte, at time.Time) ProtocolCatalog {
	failed := ProtocolCatalog{State: "unavailable"}
	if len(data) < 1 || len(data) > maxNativeCatalog || data[len(data)-1] != '\n' || !utf8.Valid(data) || bytes.ContainsRune(data, 0) {
		return failed
	}
	items := make(map[string]string)
	for _, line := range bytes.Split(data[:len(data)-1], []byte{'\n'}) {
		fields := strings.Split(string(line), "\t")
		if len(fields) != 3 && len(fields) != 6 || len(fields[0]) == 0 || len(fields[1]) == 0 || !tsharkProtocolName.MatchString(fields[2]) || len(items) >= 6000 {
			return failed
		}
		state := "registered"
		if len(fields) == 6 {
			for _, field := range fields[3:] {
				if field != "T" && field != "F" {
					return failed
				}
			}
			state = "enabled"
			if fields[3] == "F" {
				state = "disabled"
			}
		}
		if prior, ok := items[fields[2]]; ok && prior != state {
			return failed
		}
		items[fields[2]] = state
	}
	return ProtocolCatalog{State: "observed", Version: EngineVersion, ObservedAt: &at, SHA256: digest(data), Protocols: items}
}

func (r *Runner) nativeCatalog(ctx context.Context) ProtocolCatalog {
	failed := ProtocolCatalog{State: "unavailable"}
	call, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	command, rules, err := r.command(call, "", nil, "protocols")
	if err != nil {
		return failed
	}
	defer rules.Close()
	stdout, err := command.StdoutPipe()
	if err != nil || command.Start() != nil {
		return failed
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, maxNativeCatalog+1))
	if readErr != nil || len(data) > maxNativeCatalog {
		cancel()
	}
	if err := command.Wait(); err != nil || readErr != nil {
		return failed
	}
	return readNativeCatalog(data, time.Now().UTC())
}
