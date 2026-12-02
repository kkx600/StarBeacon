package worker

import (
	"context"
	"encoding/json"
	"time"

	"github.com/kkx600/StarBeacon/internal/flowmeter"
)

func (w *Indexer) ProcessFlowMetrics(ctx context.Context, data []byte) error {
	var window flowmeter.Envelope
	if err := json.Unmarshal(data, &window); err != nil {
		return err
	}
	now := time.Now().UTC()
	if !window.Window.End().AddDate(0, 0, window.Retention).After(now) {
		return nil
	}
	if err := window.Window.Validate(now); err != nil {
		return err
	}
	return w.ES.UpsertFlowMetrics(ctx, w.DB, window)
}
