package notify

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ArtifactRef identifies the artifact a message is about.
type ArtifactRef struct {
	Format  string   `json:"format"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Digest  string   `json:"digest"`
	Tags    []string `json:"tags,omitempty"`
}

// VulnItem is one finding in a message.
type VulnItem struct {
	ID        string   `json:"id"`
	Score     *float64 `json:"score"`
	Severity  string   `json:"severity"`
	Package   string   `json:"package"`
	Installed string   `json:"installed"`
	Fixed     string   `json:"fixed"`
	URL       string   `json:"url"`
}

// Message is the platform-independent content of a notification.
type Message struct {
	Event     string
	Project   string
	Artifact  ArtifactRef
	Summary   map[string]int // findings at or above MinScore, by severity
	Total     int            // number of findings at or above MinScore
	MaxScore  *float64       // highest score among them
	MinScore  float64        // channel threshold
	Vulns     []VulnItem     // findings at or above MinScore, highest score first
	Link      string         // artifact page in the UI
	Reason    string         // policy_block: why the pull was refused
	Principal string         // policy_block: who tried to pull
	Test      bool           // a test message
	At        time.Time
	// Upstream is set for upstream_new_version (upstream.go).
	Upstream *UpstreamInfo
}

var severityOrder = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

// sortVulns orders findings by score (unknown last), then severity, then id.
func sortVulns(v []VulnItem) {
	rank := map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
	sort.SliceStable(v, func(i, j int) bool {
		si, sj := -1.0, -1.0
		if v[i].Score != nil {
			si = *v[i].Score
		}
		if v[j].Score != nil {
			sj = *v[j].Score
		}
		if si != sj {
			return si > sj
		}
		if rank[v[i].Severity] != rank[v[j].Severity] {
			return rank[v[i].Severity] > rank[v[j].Severity]
		}
		return v[i].ID < v[j].ID
	})
}

func fmtScore(s *float64) string {
	if s == nil {
		return "н/д"
	}
	return strconv.FormatFloat(*s, 'f', 1, 64)
}

// clip shortens s to n runes (adding an ellipsis) and removes control
// characters.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return ' '
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func shortDigest(d string) string {
	if _, hex, ok := strings.Cut(d, ":"); ok && len(hex) > 12 {
		return hex[:12]
	}
	return d
}

// artifactTitle is "image proj/repo:tag (sha256 abc…)" or "package name 1.0".
func (m *Message) artifactTitle() (kind, name string) {
	a := m.Artifact
	if a.Format == "docker" {
		ref := m.Project + "/" + a.Name
		if len(a.Tags) > 0 {
			tags := a.Tags
			if len(tags) > 3 {
				tags = tags[:3]
			}
			ref += ":" + strings.Join(tags, ", :")
		} else {
			ref += "@" + shortDigest(a.Digest)
		}
		return "Образ", clip(ref, 200)
	}
	fm := map[string]string{"pypi": "PyPI", "composer": "Composer", "go": "Go", "npm": "npm"}[a.Format]
	if fm == "" {
		fm = a.Format
	}
	return "Пакет " + fm, clip(a.Name+" "+a.Version, 200)
}

func (m *Message) headline() string {
	switch {
	case m.Test:
		return "Anchorage: тестовое уведомление"
	case m.Event == EventPolicyBlock:
		return "Anchorage: скачивание заблокировано политикой уязвимостей"
	}
	return "Anchorage: найдены уязвимости"
}

func (m *Message) countsLine() string {
	var parts []string
	for _, s := range severityOrder {
		if s == "UNKNOWN" && m.Summary[s] == 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s %d", s, m.Summary[s]))
	}
	return strings.Join(parts, " · ")
}

func (m *Message) top(n int) []VulnItem {
	if len(m.Vulns) <= n {
		return m.Vulns
	}
	return m.Vulns[:n]
}

func safeLink(u string) string {
	if len(u) > 1000 {
		return ""
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
		return ""
	}
	return u
}

// ---------- Telegram (parse_mode HTML) ----------

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// TelegramText renders the message as Telegram HTML (at most 4096
// characters: with very long names the list of findings is dropped).
func (m *Message) TelegramText() string {
	if m.Upstream != nil {
		return m.upstreamTelegram()
	}
	if s := m.telegramText(5); utf8.RuneCountInString(s) <= 4096 {
		return s
	}
	return m.telegramText(0)
}

func (m *Message) telegramText(topN int) string {
	var b strings.Builder
	kind, name := m.artifactTitle()
	fmt.Fprintf(&b, "<b>%s</b>\n", htmlEscape(m.headline()))
	if m.Test {
		b.WriteString("Канал настроен правильно.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Проект: <b>%s</b>\n", htmlEscape(clip(m.Project, 100)))
	fmt.Fprintf(&b, "%s: <code>%s</code>\n", htmlEscape(kind), htmlEscape(name))
	if m.Event == EventPolicyBlock {
		if m.Reason != "" {
			fmt.Fprintf(&b, "Причина: %s\n", htmlEscape(clip(m.Reason, 300)))
		}
		if m.Principal != "" {
			fmt.Fprintf(&b, "Кто скачивал: <code>%s</code>\n", htmlEscape(clip(m.Principal, 100)))
		}
	}
	if m.Total > 0 {
		fmt.Fprintf(&b, "Уязвимостей с CVSS ≥ %s: <b>%d</b> (%s)\n", strconv.FormatFloat(m.MinScore, 'f', 1, 64), m.Total, htmlEscape(m.countsLine()))
		fmt.Fprintf(&b, "Максимальная оценка CVSS: <b>%s</b>\n", fmtScore(m.MaxScore))
		if topN > 0 {
			b.WriteString("\n<b>Самые опасные:</b>\n")
		}
		for _, v := range m.top(topN) {
			id := htmlEscape(clip(v.ID, 80))
			if l := safeLink(v.URL); l != "" {
				id = `<a href="` + htmlEscape(l) + `">` + id + `</a>`
			}
			line := fmt.Sprintf("• %s — %s %s, %s %s", id, fmtScore(v.Score), htmlEscape(v.Severity),
				htmlEscape(clip(v.Package, 80)), htmlEscape(clip(v.Installed, 40)))
			if v.Fixed != "" {
				line += " → " + htmlEscape(clip(v.Fixed, 60))
			}
			b.WriteString(line + "\n")
		}
		if topN > 0 && len(m.Vulns) > topN {
			fmt.Fprintf(&b, "…и ещё %d\n", len(m.Vulns)-topN)
		}
	}
	if l := safeLink(m.Link); l != "" {
		fmt.Fprintf(&b, "\n<a href=\"%s\">Открыть в Anchorage</a>", htmlEscape(l))
	}
	return b.String()
}

// ---------- Slack (mrkdwn) ----------

// slackEscape escapes the control characters of Slack mrkdwn; backticks
// become apostrophes so names cannot open a code span.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'").Replace(s)
}

func slackLink(u, text string) string {
	l := safeLink(u)
	if l == "" {
		return slackEscape(text)
	}
	l = strings.NewReplacer("|", "%7C", ">", "%3E", "<", "%3C", " ", "%20").Replace(l)
	return "<" + l + "|" + strings.ReplaceAll(slackEscape(text), "|", "¦") + ">"
}

// SlackText renders the message in Slack mrkdwn.
func (m *Message) SlackText() string {
	if m.Upstream != nil {
		return m.upstreamSlack()
	}
	var b strings.Builder
	kind, name := m.artifactTitle()
	fmt.Fprintf(&b, "*%s*\n", slackEscape(m.headline()))
	if m.Test {
		b.WriteString("Канал настроен правильно.")
		return b.String()
	}
	fmt.Fprintf(&b, "Проект: *%s*\n", slackEscape(clip(m.Project, 100)))
	fmt.Fprintf(&b, "%s: `%s`\n", slackEscape(kind), slackEscape(name))
	if m.Event == EventPolicyBlock {
		if m.Reason != "" {
			fmt.Fprintf(&b, "Причина: %s\n", slackEscape(clip(m.Reason, 300)))
		}
		if m.Principal != "" {
			fmt.Fprintf(&b, "Кто скачивал: `%s`\n", slackEscape(clip(m.Principal, 100)))
		}
	}
	if m.Total > 0 {
		fmt.Fprintf(&b, "Уязвимостей с CVSS ≥ %s: *%d* (%s)\n", strconv.FormatFloat(m.MinScore, 'f', 1, 64), m.Total, m.countsLine())
		fmt.Fprintf(&b, "Максимальная оценка CVSS: *%s*\n", fmtScore(m.MaxScore))
		b.WriteString("*Самые опасные:*\n")
		for _, v := range m.top(5) {
			line := fmt.Sprintf("• %s — %s %s, %s %s", slackLink(v.URL, clip(v.ID, 80)), fmtScore(v.Score), slackEscape(v.Severity),
				slackEscape(clip(v.Package, 80)), slackEscape(clip(v.Installed, 40)))
			if v.Fixed != "" {
				line += " → " + slackEscape(clip(v.Fixed, 60))
			}
			b.WriteString(line + "\n")
		}
		if len(m.Vulns) > 5 {
			fmt.Fprintf(&b, "…и ещё %d\n", len(m.Vulns)-5)
		}
	}
	if safeLink(m.Link) != "" {
		b.WriteString(slackLink(m.Link, "Открыть в Anchorage"))
	}
	return strings.TrimRight(b.String(), "\n")
}

// SlackPayload is the JSON body for a Slack incoming webhook.
func (m *Message) SlackPayload() []byte {
	text := m.SlackText()
	b, _ := json.Marshal(map[string]any{
		"text": text,
		"blocks": []any{map[string]any{
			"type": "section",
			"text": map[string]string{"type": "mrkdwn", "text": text},
		}},
	})
	return b
}

// ---------- Bitrix24 (BB-code) ----------

// bbEscape neutralises BB-code: square brackets become full-width ones.
func bbEscape(s string) string {
	return strings.NewReplacer("[", "［", "]", "］").Replace(s)
}

func bbLink(u, text string) string {
	l := safeLink(u)
	if l == "" {
		return bbEscape(text)
	}
	l = strings.NewReplacer("[", "%5B", "]", "%5D", " ", "%20").Replace(l)
	return "[URL=" + l + "]" + bbEscape(text) + "[/URL]"
}

// BitrixText renders the message in Bitrix24 BB-code.
func (m *Message) BitrixText() string {
	if m.Upstream != nil {
		return m.upstreamBitrix()
	}
	var b strings.Builder
	kind, name := m.artifactTitle()
	fmt.Fprintf(&b, "[B]%s[/B]\n", bbEscape(m.headline()))
	if m.Test {
		b.WriteString("Канал настроен правильно.")
		return b.String()
	}
	fmt.Fprintf(&b, "Проект: [B]%s[/B]\n", bbEscape(clip(m.Project, 100)))
	fmt.Fprintf(&b, "%s: %s\n", bbEscape(kind), bbEscape(name))
	if m.Event == EventPolicyBlock {
		if m.Reason != "" {
			fmt.Fprintf(&b, "Причина: %s\n", bbEscape(clip(m.Reason, 300)))
		}
		if m.Principal != "" {
			fmt.Fprintf(&b, "Кто скачивал: %s\n", bbEscape(clip(m.Principal, 100)))
		}
	}
	if m.Total > 0 {
		fmt.Fprintf(&b, "Уязвимостей с CVSS ≥ %s: [B]%d[/B] (%s)\n", strconv.FormatFloat(m.MinScore, 'f', 1, 64), m.Total, m.countsLine())
		fmt.Fprintf(&b, "Максимальная оценка CVSS: [B]%s[/B]\n", fmtScore(m.MaxScore))
		b.WriteString("[B]Самые опасные:[/B]\n")
		for _, v := range m.top(5) {
			line := fmt.Sprintf("• %s — %s %s, %s %s", bbLink(v.URL, clip(v.ID, 80)), fmtScore(v.Score), bbEscape(v.Severity),
				bbEscape(clip(v.Package, 80)), bbEscape(clip(v.Installed, 40)))
			if v.Fixed != "" {
				line += " → " + bbEscape(clip(v.Fixed, 60))
			}
			b.WriteString(line + "\n")
		}
		if len(m.Vulns) > 5 {
			fmt.Fprintf(&b, "…и ещё %d\n", len(m.Vulns)-5)
		}
	}
	if safeLink(m.Link) != "" {
		b.WriteString(bbLink(m.Link, "Открыть в Anchorage"))
	}
	return strings.TrimRight(b.String(), "\n")
}

// ---------- generic webhook (JSON) ----------

// WebhookPayload is the JSON body sent to webhook channels.
type WebhookPayload struct {
	Event           string         `json:"event"`
	Test            bool           `json:"test,omitempty"`
	Project         string         `json:"project"`
	Artifact        ArtifactRef    `json:"artifact"`
	Summary         map[string]int `json:"summary"`
	Total           int            `json:"total"`
	MaxScore        *float64       `json:"max_score"`
	MinScore        float64        `json:"min_score"`
	Vulnerabilities []VulnItem     `json:"vulnerabilities"`
	Link            string         `json:"link"`
	Reason          string         `json:"reason,omitempty"`
	Principal       string         `json:"principal,omitempty"`
	Upstream        *UpstreamInfo  `json:"upstream,omitempty"`
	SentAt          time.Time      `json:"sent_at"`
}

// WebhookBody renders the webhook JSON (top 20 findings by score).
func (m *Message) WebhookBody() []byte {
	sum := map[string]int{}
	for _, s := range severityOrder {
		sum[s] = m.Summary[s]
	}
	vulns := []VulnItem{}
	for _, v := range m.top(20) {
		v.URL = safeLink(v.URL)
		vulns = append(vulns, v)
	}
	ev := m.Event
	if m.Test {
		ev = EventTest
	}
	at := m.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	b, _ := json.Marshal(WebhookPayload{Event: ev, Test: m.Test, Project: m.Project, Artifact: m.Artifact, Summary: sum, Total: m.Total,
		MaxScore: m.MaxScore, MinScore: m.MinScore, Vulnerabilities: vulns, Link: m.Link, Reason: m.Reason, Principal: m.Principal,
		Upstream: m.Upstream, SentAt: at.UTC().Truncate(time.Second)})
	return b
}
