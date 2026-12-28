package main

import (
	"slices"
	"testing"
)

func TestRoleFromArgumentOrProgramName(t *testing.T) {
	for _, tc := range []struct {
		arguments, rest []string
		want            string
	}{
		{[]string{"/opt/bin/starbeacon"}, []string{"/opt/bin/starbeacon"}, "platform"},
		{[]string{"starbeacon", "worker", "--version"}, []string{"starbeacon", "--version"}, "worker"},
		{[]string{"starbeacon", "platform"}, []string{"starbeacon"}, "platform"},
		{[]string{"/usr/local/bin/starbeacon-ingest", "--version"}, []string{"/usr/local/bin/starbeacon-ingest", "--version"}, "ingest"},
		{[]string{"starbeacon-worker", "ingest"}, []string{"starbeacon-worker"}, "ingest"},
		{[]string{"starbeacon-agent", "--version"}, []string{"starbeacon-agent", "--version"}, "platform"},
		{[]string{"starbeacon", "unknown"}, []string{"starbeacon", "unknown"}, "platform"},
	} {
		if got, rest := role(tc.arguments); got != tc.want || !slices.Equal(rest, tc.rest) {
			t.Fatal("角色判断错误", tc.arguments, got, rest)
		}
	}
}
