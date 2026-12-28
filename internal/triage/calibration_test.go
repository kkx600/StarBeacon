package triage

import (
	"math"
	"testing"
	"time"
)

// history 依次给出每段的分数、总数和判断正确的数量。
func history(groups ...[3]float64) (out []Sample) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, group := range groups {
		for i := range int(group[1]) {
			at = at.Add(time.Minute)
			out = append(out, Sample{Score: group[0], Correct: i < int(group[2]), Assessed: at})
		}
	}
	return out
}

func TestCalibrationReplacesReportedScoresWithObservedAccuracy(t *testing.T) {
	report := Calibrate(history([3]float64{0.65, 40, 20}, [3]float64{0.92, 60, 48}))
	if !report.Qualified || report.Samples != 100 || report.Correct != 68 || len(report.Bands) != 2 {
		t.Fatalf("校准结果不正确 %+v", report)
	}
	now := time.Now()
	low, high := report.Apply(0.66, now), report.Apply(0.93, now)
	if low == nil || high == nil || math.Abs(low.Score-0.5) > 0.02 || math.Abs(high.Score-0.79) > 0.02 || high.Lower >= high.Score || !high.Valid() {
		t.Fatalf("没有按实际准确率换算 %+v %+v", low, high)
	}
	// 高于已有样本的分数沿用最高一段，低于已有样本的分数没有依据，不换算。
	if top := report.Apply(1, now); top == nil || top.Score != high.Score {
		t.Error("最高分没有沿用最高一段", top)
	}
	if report.Apply(0.2, now) != nil {
		t.Error("没有样本的分数被换算")
	}
	if report.ErrorRate < 0.1 || report.ErrorRate > 0.2 {
		t.Error("平均差距不正确", report.ErrorRate)
	}
}

func TestCalibrationMergesNoisyAndSmallBands(t *testing.T) {
	// 0.75 段的准确率反而高于 0.92 段，两段应合并；0.98 段样本过少，并入相邻一段。
	report := Calibrate(history([3]float64{0.55, 20, 6}, [3]float64{0.75, 20, 18}, [3]float64{0.92, 20, 12}, [3]float64{0.98, 5, 5}))
	previous := 0.0
	for _, band := range report.Bands {
		if band.Samples < CalibrationBlock || band.Accuracy < previous || band.Lower > band.Accuracy {
			t.Errorf("分数段不符合要求 %+v", report.Bands)
		}
		previous = band.Accuracy
	}
	if report.Bands[len(report.Bands)-1].To != 1 || report.Apply(0.75, time.Now()).Score != report.Apply(0.98, time.Now()).Score {
		t.Errorf("分数段没有合并 %+v", report.Bands)
	}
	if all := Calibrate(history([3]float64{0.9, 60, 60})); all.Apply(0.9, time.Now()).Score >= 1 {
		t.Error("少量样本全部正确时不应得出 100%")
	}
	if few := Calibrate(history([3]float64{0.9, 49, 49})); few.Qualified || few.Apply(0.9, time.Now()) != nil {
		t.Error("样本不足时不应换算")
	}
	if one := Calibrate(history([3]float64{0.3, 3, 1}, [3]float64{0.9, 60, 50})); len(one.Bands) != 1 || one.Bands[0].Samples != 63 {
		t.Errorf("开头样本过少的一段没有合并 %+v", one.Bands)
	}
}

func TestCalibrationDetectsWorseRecentResults(t *testing.T) {
	for name, input := range map[string]struct {
		samples  []Sample
		degraded bool
	}{
		"表现稳定":        {history([3]float64{0.9, 80, 72}, [3]float64{0.9, 30, 27}), false},
		"小幅波动":        {history([3]float64{0.9, 80, 72}, [3]float64{0.9, 30, 24}), false},
		"明显变差":        {history([3]float64{0.9, 80, 72}, [3]float64{0.9, 30, 15}), true},
		"没有历史时低于自报分数": {history([3]float64{0.9, 30, 14}), true},
		"没有历史但与自报相符":  {history([3]float64{0.9, 30, 26}), false},
		"样本太少":        {history([3]float64{0.9, 29, 0}), false},
	} {
		if report := Calibrate(input.samples); report.Degraded != input.degraded {
			t.Errorf("%s：判断不正确 %+v", name, report)
		}
	}
}
