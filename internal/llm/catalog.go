package llm

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// maximumCatalog 限制一次返回的模型数量，聚合平台可能列出上千个。
const maximumCatalog = 1000

// CatalogModel 是提供方公布的模型。上下文等信息只有部分提供方会给，缺失时留空由管理员填写。
type CatalogModel struct {
	ID              string `json:"id"`
	Name            string `json:"name,omitempty"`
	ContextTokens   int64  `json:"context_tokens,omitempty"`
	MaxOutputTokens int64  `json:"max_output_tokens,omitempty"`
	Vision          *bool  `json:"vision,omitempty"`
}

// Catalog 读取提供方的模型列表，不产生生成费用。
func (c Client) Catalog(ctx context.Context, config Config) ([]CatalogModel, Result) {
	out := Result{State: "failed", Code: "invalid_config"}
	probe := config
	probe.Enabled = true
	if probe.IsDecision() || probe.Validate(c.Policy) != nil {
		return nil, out
	}
	work, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client := c.httpClient(config, 8*minimumResponseBytes)
	defer client.CloseIdleConnections()
	var raw []byte
	var status int
	var err error
	if config.Kind == KindClaude {
		raw, status, err = claudeModels(work, client, config)
	} else {
		raw, status, err = openaiModels(work, client, config)
	}
	if err != nil {
		return nil, classify(err, status, false, work.Err() != nil)
	}
	models, ok := parseCatalog(raw)
	if !ok {
		out.Code = "invalid_response"
		return nil, out
	}
	return models, Result{State: "succeeded", Code: "completed"}
}

// parseCatalog 兼容各家在标准字段之外附带的上下文与图片能力。
func parseCatalog(raw []byte) ([]CatalogModel, bool) {
	var body struct {
		Data []struct {
			ID            string `json:"id"`
			DisplayName   string `json:"display_name"`
			Name          string `json:"name"`
			ContextLength int64  `json:"context_length"`
			ContextWindow int64  `json:"context_window"`
			MaxModelLen   int64  `json:"max_model_len"`
			MaxInput      int64  `json:"max_input_tokens"`
			MaxTokens     int64  `json:"max_tokens"`
			ImageIn       *bool  `json:"supports_image_in"`
			Architecture  *struct {
				Input []string `json:"input_modalities"`
			} `json:"architecture"`
			Capabilities json.RawMessage `json:"capabilities"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &body) != nil || body.Data == nil {
		return nil, false
	}
	models := []CatalogModel{}
	for _, row := range body.Data {
		if row.ID == "" || !clean(row.ID, 128) || len(models) >= maximumCatalog {
			continue
		}
		model := CatalogModel{ID: row.ID, Vision: row.ImageIn}
		if name := strings.TrimSpace(row.DisplayName); name != "" && name != row.ID && clean(name, 128) {
			model.Name = name
		} else if name := strings.TrimSpace(row.Name); name != "" && name != row.ID && clean(name, 128) {
			model.Name = name
		}
		if size := max(row.ContextLength, row.ContextWindow, row.MaxModelLen, row.MaxInput); size >= minimumContextTokens && size <= maximumContextTokens {
			model.ContextTokens = size
		}
		if row.MaxTokens > 0 {
			model.MaxOutputTokens = min(row.MaxTokens, maximumOutputTokens)
		}
		if row.Architecture != nil {
			vision := slices.Contains(row.Architecture.Input, "image")
			model.Vision = &vision
		}
		var capabilities struct {
			Image *struct {
				Supported bool `json:"supported"`
			} `json:"image_input"`
		}
		if json.Unmarshal(row.Capabilities, &capabilities) == nil && capabilities.Image != nil {
			model.Vision = &capabilities.Image.Supported
		}
		models = append(models, model)
	}
	slices.SortFunc(models, func(a, b CatalogModel) int { return strings.Compare(a.ID, b.ID) })
	return models, true
}
