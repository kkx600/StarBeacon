package llm

const maximumBudget = 1_000_000_000_000
const tokensPerMillion = 1_000_000
const maximumPrice = 1_000_000_000
const maximumUsage = 10_000_000

// Price 保存配置修订的币种与每百万输入、输出 Token 的计价。
type Price struct {
	Currency     string `json:"currency"`
	InputMicros  int64  `json:"input_micros_per_million"`
	OutputMicros int64  `json:"output_micros_per_million"`
}

type Cost struct {
	Currency string `json:"currency"`
	Micros   int64  `json:"micros"`
}

func (p Price) Valid() bool {
	if len(p.Currency) != 3 || p.InputMicros < 0 || p.InputMicros > maximumPrice || p.OutputMicros < 0 || p.OutputMicros > maximumPrice {
		return false
	}
	for _, c := range p.Currency {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

func (u Usage) Valid() bool {
	return u.InputTokens >= 0 && u.InputTokens <= maximumUsage && u.OutputTokens >= 0 && u.OutputTokens <= maximumUsage &&
		u.TotalTokens == u.InputTokens+u.OutputTokens
}

func (p *Price) Cost(usage *Usage) *Cost {
	if p == nil || !p.Valid() || usage == nil || !usage.Valid() {
		return nil
	}
	product := usage.InputTokens*p.InputMicros + usage.OutputTokens*p.OutputMicros
	return &Cost{Currency: p.Currency, Micros: (product + tokensPerMillion - 1) / tokensPerMillion}
}
