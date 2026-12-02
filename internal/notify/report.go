package notify

import (
	"net/url"
	"time"

	"github.com/kkx600/StarBeacon/internal/contract"
)

const ReportStream = "reports"

type ReportSummary struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Revision    int64     `json:"revision"`
	PublishedAt time.Time `json:"published_at"`
	DownloadURL string    `json:"download_url"`
}

func validReportMessage(config Config, message Message) bool {
	if message.Report == nil {
		return true
	}
	r := message.Report
	if !config.Accepts(ReportStream) || !contract.ValidID(r.ID) || !plain(r.Title, 128) || r.Title == "" || r.Revision < 1 ||
		r.PublishedAt.IsZero() || len(message.Alerts)+len(message.Quality)+len(message.Logs) != 0 || message.HasResponse() {
		return false
	}
	u, err := url.Parse(r.DownloadURL)
	return err == nil && (u.Scheme == "" || u.Scheme == "https" || u.Scheme == "http") && u.User == nil && u.Fragment == "" &&
		u.Path == "/reports/records" && u.RawQuery == "download="+r.ID
}
