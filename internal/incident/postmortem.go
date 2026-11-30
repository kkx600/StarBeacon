package incident

import (
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
)

type Knowledge struct {
	Title   string `json:"title"`
	Lesson  string `json:"lesson"`
	Actions string `json:"actions"`
}

var identifyingText = regexp.MustCompile(`(?i)(https?://|[[:alnum:]._%+-]+@[[:alnum:].-]+|(?:password|token|secret|api[_-]?key)[[:space:]]*[:=]|(?:密码|口令|密钥)\s*[:：=]|\b[a-f0-9]{64}\b|\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b)`)
var addressToken = regexp.MustCompile(`(?i)[0-9a-f][0-9a-f:.%-]+|::[0-9a-f:.%-]*`)

func (k Knowledge) Validate() error {
	if k.Title == "" || k.Lesson == "" || k.Actions == "" || !Text(k.Title, 120, false) || !Text(k.Lesson, 2048, true) || !Text(k.Actions, 2048, true) {
		return ErrInput
	}
	for _, field := range []string{k.Title, k.Lesson, k.Actions} {
		if identifyingText.MatchString(field) {
			return ErrInput
		}
		for _, token := range addressToken.FindAllString(field, -1) {
			if _, err := netip.ParseAddr(strings.Trim(token, ".")); err == nil {
				return ErrInput
			}
		}
		for _, token := range strings.FieldsFunc(field, func(r rune) bool {
			return r != ':' && r != '.' && r != '-' && r != '%' && (r > unicode.MaxASCII || !unicode.IsLetter(r) && !unicode.IsDigit(r))
		}) {
			token = strings.Trim(token, ".")
			if _, err := netip.ParseAddr(token); err == nil {
				return ErrInput
			}
			if _, err := net.ParseMAC(token); err == nil {
				return ErrInput
			}
		}
	}
	return nil
}

type PostmortemInput struct {
	Revision int64      `json:"expected_revision"`
	Action   string     `json:"action"`
	Content  *Knowledge `json:"content,omitempty"`
	Redacted bool       `json:"redacted,omitempty"`
	Comment  string     `json:"comment,omitempty"`
}

func (i PostmortemInput) Validate() error {
	if i.Revision < 0 || i.Revision >= MaxRevision || !Text(i.Comment, 1024, true) {
		return ErrInput
	}
	switch i.Action {
	case "save":
		if i.Content != nil && i.Content.Validate() == nil && !i.Redacted && i.Comment == "" {
			return nil
		}
	case "submit", "approve":
		if i.Revision > 0 && i.Content == nil && i.Redacted && i.Comment == "" {
			return nil
		}
	case "reject":
		if i.Revision > 0 && i.Content == nil && !i.Redacted && i.Comment != "" {
			return nil
		}
	}
	return ErrInput
}

type Postmortem struct {
	ID             string    `json:"id"`
	Revision       int64     `json:"revision"`
	SourceRevision int64     `json:"source_revision"`
	State          string    `json:"state"`
	Content        Knowledge `json:"content"`
	AuthorID       string    `json:"author_id"`
	ActorID        string    `json:"actor_id"`
	Comment        string    `json:"comment,omitempty"`
	RecordedAt     time.Time `json:"recorded_at"`
}

type PublishedLesson struct {
	ID          string    `json:"id"`
	Content     Knowledge `json:"content"`
	PublishedAt time.Time `json:"published_at"`
}

type KnowledgePage struct {
	Items []PublishedLesson `json:"items"`
	Next  string            `json:"next_cursor"`
}
