package worker

import (
	"strconv"
	"testing"
)

func TestSampledMinutesOnlyLetsTheFirstBatchRegister(t *testing.T) {
	var s sampledMinutes
	if !s.claim("tenant/1", "a") || s.claim("tenant/1", "b") || !s.claim("tenant/1", "a") {
		t.Fatal("同一分钟应只由首个批次登记，重投可继续")
	}
	if !s.claim("tenant/2", "b") || !s.claim("other/1", "b") {
		t.Fatal("其他分钟或租户被误跳过")
	}
	for i := range 5000 {
		s.claim("tenant/"+strconv.Itoa(i+10), "c")
	}
	if len(s.owners) > 4096 {
		t.Fatal("登记记录没有上限", len(s.owners))
	}
}
