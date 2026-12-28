package triage

import (
	"math"
	"slices"
	"time"
)

const (
	// CalibrationSamples 是计算校准所需的最少人工结论，每个分数段还须有 CalibrationBlock 条。
	CalibrationSamples = 50
	CalibrationBlock   = 15
	// RecentSamples 是判断准确率是否下降时使用的最近样本数。
	RecentSamples = 30

	ConfidenceReported   = "self_reported"
	ConfidenceCalibrated = "calibrated"
)

// Sample 是模型判为真实攻击、并且已有明确人工结论的一条告警。
type Sample struct {
	Score    float64
	Correct  bool
	Assessed time.Time
}

// CalibrationBand 是一个分数段的实际准确率。Lower 为 95% 置信区间的下限。
type CalibrationBand struct {
	From     float64 `json:"from"`
	To       float64 `json:"to"`
	Samples  int     `json:"samples"`
	Correct  int     `json:"correct"`
	Accuracy float64 `json:"accuracy"`
	Lower    float64 `json:"lower"`
}

// CalibrationReport 描述一个模型修订的自报分数与实际准确率的关系。
type CalibrationReport struct {
	Samples   int               `json:"samples"`
	Correct   int               `json:"correct"`
	Bands     []CalibrationBand `json:"bands"`
	Qualified bool              `json:"qualified"`
	// ErrorRate 是自报分数与实际准确率的平均差距。
	ErrorRate float64 `json:"error"`
	// Recent 为最近的样本，Expected 是按此前的表现应有的准确率。Degraded 表示明显低于预期。
	Recent         int     `json:"recent_samples"`
	RecentAccuracy float64 `json:"recent_accuracy"`
	Expected       float64 `json:"expected_accuracy"`
	Degraded       bool    `json:"degraded"`
}

// Calibration 是研判完成时固定的校准结果，之后的策略评估都使用同一数值。
type Calibration struct {
	Score      float64   `json:"score"`
	Lower      float64   `json:"lower"`
	Samples    int       `json:"samples"`
	ComputedAt time.Time `json:"computed_at"`
}

func (c Calibration) Valid() bool {
	unit := func(v float64) bool { return !math.IsNaN(v) && v >= 0 && v <= 1 }
	return unit(c.Score) && unit(c.Lower) && c.Lower <= c.Score && c.Samples >= CalibrationBlock && !c.ComputedAt.IsZero()
}

var calibrationEdges = []float64{0, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 1}

// wilson 返回比例的置信区间，样本少时区间更宽。
func wilson(correct, total int, z float64) (lower, upper float64) {
	if total == 0 {
		return 0, 1
	}
	n, p := float64(total), float64(correct)/float64(total)
	center, spread := p+z*z/(2*n), z*math.Sqrt(p*(1-p)/n+z*z/(4*n*n))
	return max(0, (center-spread)/(1+z*z/n)), min(1, (center+spread)/(1+z*z/n))
}

// 相邻分数段合并到样本足够且准确率随分数递增。分数更高而准确率更低，说明差异来自偶然，不应据此区别对待。
func calibrationBands(samples []Sample) []CalibrationBand {
	var bands []CalibrationBand
	for i := range len(calibrationEdges) - 1 {
		band := CalibrationBand{From: calibrationEdges[i], To: calibrationEdges[i+1]}
		for _, sample := range samples {
			if sample.Score >= band.From && (sample.Score < band.To || band.To == 1) {
				band.Samples++
				if sample.Correct {
					band.Correct++
				}
			}
		}
		if band.Samples > 0 {
			bands = append(bands, band)
		}
	}
	rate := func(b CalibrationBand) float64 { return float64(b.Correct) / float64(b.Samples) }
	for i := 0; i < len(bands) && len(bands) > 1; {
		next := i + 1
		if next == len(bands) {
			if bands[i].Samples >= CalibrationBlock {
				break
			}
			i, next = i-1, i
		} else if bands[i].Samples >= CalibrationBlock && bands[next].Samples >= CalibrationBlock && rate(bands[i]) <= rate(bands[next]) {
			i++
			continue
		}
		bands[i].To, bands[i].Samples, bands[i].Correct = bands[next].To, bands[i].Samples+bands[next].Samples, bands[i].Correct+bands[next].Correct
		bands = slices.Delete(bands, next, next+1)
		i = max(0, i-1)
	}
	for i := range bands {
		// 加入一次成功和一次失败，少量样本全部正确时不会得出 100%。
		bands[i].Accuracy = float64(bands[i].Correct+1) / float64(bands[i].Samples+2)
		bands[i].Lower, _ = wilson(bands[i].Correct, bands[i].Samples, 1.96)
		bands[i].Lower = min(bands[i].Lower, bands[i].Accuracy)
	}
	return bands
}

func bandFor(bands []CalibrationBand, score float64) *CalibrationBand {
	for i := range bands {
		if score >= bands[i].From && (score < bands[i].To || i == len(bands)-1) {
			return &bands[i]
		}
	}
	return nil
}

// Calibrate 由人工结论计算实际准确率，并检查最近的表现是否明显变差。
func Calibrate(samples []Sample) CalibrationReport {
	samples = slices.Clone(samples)
	slices.SortStableFunc(samples, func(a, b Sample) int { return a.Assessed.Compare(b.Assessed) })
	out := CalibrationReport{Samples: len(samples), Bands: []CalibrationBand{}}
	for _, sample := range samples {
		if sample.Correct {
			out.Correct++
		}
	}
	if len(samples) >= CalibrationSamples {
		out.Bands = calibrationBands(samples)
		out.Qualified = true
		for _, sample := range samples {
			out.ErrorRate += math.Abs(sample.Score-bandFor(out.Bands, max(sample.Score, out.Bands[0].From)).Accuracy) / float64(len(samples))
		}
	}
	if len(samples) < RecentSamples {
		return out
	}
	earlier, recent := samples[:len(samples)-RecentSamples], samples[len(samples)-RecentSamples:]
	// 此前样本足够时与其比较，否则与模型自己报告的分数比较。
	var bands []CalibrationBand
	if len(earlier) >= CalibrationSamples {
		bands = calibrationBands(earlier)
	}
	correct := 0
	for _, sample := range recent {
		expected := sample.Score
		if band := bandFor(bands, sample.Score); band != nil {
			expected = band.Accuracy
		}
		out.Expected += expected / RecentSamples
		if sample.Correct {
			correct++
		}
	}
	out.Recent, out.RecentAccuracy = RecentSamples, float64(correct)/RecentSamples
	_, upper := wilson(correct, RecentSamples, 1.96)
	out.Degraded = upper < out.Expected
	return out
}

// Apply 把自报分数换算为实际准确率。样本不足，或分数低于已有样本的范围时不换算。
func (r CalibrationReport) Apply(score float64, computed time.Time) *Calibration {
	if !r.Qualified {
		return nil
	}
	band := bandFor(r.Bands, score)
	if band == nil || band.Samples < CalibrationBlock {
		return nil
	}
	return &Calibration{Score: band.Accuracy, Lower: band.Lower, Samples: band.Samples, ComputedAt: computed.UTC().Truncate(time.Microsecond)}
}
