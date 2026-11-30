package incident

import "time"

type TimelineEntry struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	ID      string    `json:"id"`
	Actor   string    `json:"actor,omitempty"`
	State   string    `json:"state,omitempty"`
	EventID string    `json:"event_id,omitempty"`
	Digest  string    `json:"raw_sha256,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

type TimelinePage struct {
	Items []TimelineEntry `json:"items"`
	Next  string          `json:"next_cursor"`
}
