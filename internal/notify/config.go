// Package notify delivers vulnerability notifications (scan found
// vulnerabilities above a channel's CVSS threshold, a pull was blocked by
// the vulnerability policy) to Telegram, Slack, Bitrix24 and generic
// webhooks.
//
// Channels are global (project_id NULL) or per project; a project also uses
// the global channels unless its inherit_global flag is off. Secrets in a
// channel config (Telegram bot token, webhook HMAC secret and header values,
// Slack and Bitrix24 webhook URLs) are encrypted with internal/secrets and
// never returned by the API.
package notify

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"anchorage/internal/secrets"
)

// Channel types.
const (
	TypeTelegram = "telegram"
	TypeWebhook  = "webhook"
	TypeSlack    = "slack"
	TypeBitrix24 = "bitrix24"
)

// Types lists the channel types.
var Types = []string{TypeTelegram, TypeWebhook, TypeSlack, TypeBitrix24}

// Events.
const (
	EventScanVulnerable = "scan_vulnerable"
	EventPolicyBlock    = "policy_block"
	// EventUpstreamNewVersion: an upstream watch found a newer image tag /
	// package version, or a watched tag changed its digest (upstream.go).
	EventUpstreamNewVersion = "upstream_new_version"
	EventTest               = "test" // test message (log only)
)

// Events lists the events a channel may subscribe to.
var Events = []string{EventScanVulnerable, EventPolicyBlock, EventUpstreamNewVersion}

// ValidType reports whether t is a channel type.
func ValidType(t string) bool {
	for _, x := range Types {
		if x == t {
			return true
		}
	}
	return false
}

// Config is the configuration of a channel (union of all types; only the
// fields of the channel's type are used).
type Config struct {
	// telegram
	BotToken        string `json:"bot_token,omitempty"` // secret
	ChatID          string `json:"chat_id,omitempty"`
	MessageThreadID int64  `json:"message_thread_id,omitempty"`
	// webhook
	URL     string            `json:"url,omitempty"`
	Secret  string            `json:"secret,omitempty"`  // secret: HMAC-SHA256 key
	Headers map[string]string `json:"headers,omitempty"` // values secret
	// slack, bitrix24
	WebhookURL string `json:"webhook_url,omitempty"` // secret
	DialogID   string `json:"dialog_id,omitempty"`   // bitrix24
}

// fields lists the config fields of each type; secret fields are marked.
var fields = map[string][]struct {
	name   string
	secret bool
}{
	TypeTelegram: {{"bot_token", true}, {"chat_id", false}, {"message_thread_id", false}},
	TypeWebhook:  {{"url", false}, {"secret", true}, {"headers", false}}, // header values: secret, handled separately
	TypeSlack:    {{"webhook_url", true}},
	TypeBitrix24: {{"webhook_url", true}, {"dialog_id", false}},
}

func (c *Config) secretPtr(name string) *string {
	switch name {
	case "bot_token":
		return &c.BotToken
	case "secret":
		return &c.Secret
	case "webhook_url":
		return &c.WebhookURL
	}
	return nil
}

// secretValues lists the strings to hide in delivery errors: the secrets
// and, for secret URLs, every form an error may quote them in (raw,
// canonical, redacted, the path that holds the key).
func (c *Config) secretValues() []string {
	var out []string
	add := func(v string, minLen int) {
		if v != "" && len(v) >= minLen {
			out = append(out, v)
		}
	}
	add(c.BotToken, 1)
	add(c.Secret, 1)
	for _, v := range c.Headers {
		add(v, 8) // short values ("1") would mangle unrelated text
	}
	if c.WebhookURL != "" {
		add(c.WebhookURL, 1)
		if u, err := url.Parse(c.WebhookURL); err == nil {
			add(u.String(), 1)
			add(u.Redacted(), 1)
			add(u.EscapedPath(), 8)
			add(u.Path, 8)
			add(u.RawQuery, 8)
		}
	}
	// Longest first so that a shorter form never splits a longer one.
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// origin is scheme://host[:port] of a URL (lowercase), "" if unparsable.
func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// ErrInvalid wraps validation errors (shown to the user).
var ErrInvalid = errors.New("invalid channel")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Merge applies an API config object to old (the decrypted current config,
// zero for a new channel). Secret fields keep their old value when omitted,
// null or given as an object (the {"set": true} placeholder the API
// returns); a string replaces them. Unknown fields are refused.
func Merge(typ string, old Config, in map[string]json.RawMessage) (Config, error) {
	fs, ok := fields[typ]
	if !ok {
		return Config{}, invalid("неизвестный тип канала %q", typ)
	}
	known := map[string]bool{}
	for _, f := range fs {
		known[f.name] = true
	}
	for k := range in {
		if !known[k] {
			return Config{}, invalid("config.%s: поле не поддерживается типом %s", k, typ)
		}
	}
	c := old
	c.Headers = nil
	if old.Headers != nil {
		c.Headers = map[string]string{}
		for k, v := range old.Headers {
			c.Headers[k] = v
		}
	}
	secretGiven := map[string]bool{}
	keptHeaders := len(c.Headers) > 0 // headers omitted: all kept
	for _, f := range fs {
		raw, ok := in[f.name]
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(string(raw))
		if f.secret {
			if trimmed == "null" || strings.HasPrefix(trimmed, "{") {
				continue // keep
			}
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return Config{}, invalid("config.%s: ожидается строка", f.name)
			}
			*c.secretPtr(f.name) = strings.TrimSpace(s)
			secretGiven[f.name] = true
			continue
		}
		switch f.name {
		case "chat_id", "url", "dialog_id":
			var s string
			if trimmed != "null" {
				if err := json.Unmarshal(raw, &s); err != nil {
					// chat ids are often typed as numbers
					var n json.Number
					if err2 := json.Unmarshal(raw, &n); err2 != nil || f.name == "url" {
						return Config{}, invalid("config.%s: ожидается строка", f.name)
					}
					s = n.String()
				}
			}
			s = strings.TrimSpace(s)
			switch f.name {
			case "chat_id":
				c.ChatID = s
			case "url":
				c.URL = s
			case "dialog_id":
				c.DialogID = s
			}
		case "message_thread_id":
			c.MessageThreadID = 0
			if trimmed == "null" || trimmed == `""` {
				continue
			}
			var n json.Number
			if err := json.Unmarshal(raw, &n); err != nil {
				var s string
				if json.Unmarshal(raw, &s) != nil {
					return Config{}, invalid("config.message_thread_id: ожидается число")
				}
				n = json.Number(strings.TrimSpace(s))
			}
			v, err := strconv.ParseInt(string(n), 10, 64)
			if err != nil || v < 0 {
				return Config{}, invalid("config.message_thread_id: ожидается положительное целое число")
			}
			c.MessageThreadID = v
		case "headers":
			// Header values are secret: a string sets the value, null or
			// the {"set": true} placeholder keeps the stored one; headers
			// missing from the object are removed (null / {} remove all).
			c.Headers, keptHeaders = nil, false
			if trimmed == "null" {
				continue
			}
			var h map[string]json.RawMessage
			if err := json.Unmarshal(raw, &h); err != nil {
				return Config{}, invalid("config.headers: ожидается объект «имя: значение»")
			}
			for k, v := range h {
				if c.Headers == nil {
					c.Headers = map[string]string{}
				}
				vt := strings.TrimSpace(string(v))
				if vt == "null" || strings.HasPrefix(vt, "{") {
					prev, ok := old.Headers[k]
					if !ok {
						return Config{}, invalid("config.headers: значение заголовка %q не задано", k)
					}
					c.Headers[k], keptHeaders = prev, true
					continue
				}
				var sv string
				if err := json.Unmarshal(v, &sv); err != nil {
					return Config{}, invalid("config.headers: значение заголовка %q: ожидается строка", k)
				}
				c.Headers[k] = sv
			}
		}
	}
	// A new webhook receiver (scheme, host or port changed) must not get the
	// stored signing secret or header values: they have to be entered again.
	if typ == TypeWebhook && old.URL != "" && origin(old.URL) != origin(c.URL) {
		if old.Secret != "" && !secretGiven["secret"] {
			return Config{}, invalid("config.secret: адрес получателя изменился — введите секрет подписи заново (пустая строка отключает подпись)")
		}
		if keptHeaders {
			return Config{}, invalid("config.headers: адрес получателя изменился — введите значения заголовков заново")
		}
	}
	return c, nil
}

var (
	botTokenRe = regexp.MustCompile(`^[0-9]{3,20}:[A-Za-z0-9_-]{20,100}$`)
	chatIDRe   = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{4,64})$`)
	dialogIDRe = regexp.MustCompile(`^(chat)?[0-9]{1,20}$`)
	headerRe   = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

// reservedHeaders may not be set by webhook channels.
var reservedHeaders = map[string]bool{
	"host": true, "content-length": true, "content-type": true, "transfer-encoding": true, "connection": true,
	"x-anchorage-signature": true, "x-anchorage-event": true, "x-anchorage-delivery": true, "user-agent": true, "te": true, "upgrade": true,
}

// Validate checks the config of a channel of type typ. allowPrivate allows
// webhook URLs with private IP literals.
func (c *Config) Validate(typ string, allowPrivate bool) error {
	switch typ {
	case TypeTelegram:
		if !botTokenRe.MatchString(c.BotToken) {
			return invalid("config.bot_token: укажите токен бота в формате 123456:ABC… (выдаёт @BotFather)")
		}
		if !chatIDRe.MatchString(c.ChatID) {
			return invalid("config.chat_id: укажите числовой id чата (например -1001234567890) или @имя_канала")
		}
	case TypeWebhook:
		u, err := checkURL(c.URL, false)
		if err != nil {
			return invalid("config.url: %v", err)
		}
		c.URL = u.String()
		if !allowPrivate {
			if ip, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil && !publicAddr(ip) {
				return invalid("config.url: адреса внутренней сети запрещены (notifications.allow_private_webhooks)")
			}
			if h := strings.ToLower(u.Hostname()); h == "localhost" || strings.HasSuffix(h, ".localhost") {
				return invalid("config.url: адреса внутренней сети запрещены (notifications.allow_private_webhooks)")
			}
		}
		if len(c.Secret) > 256 {
			return invalid("config.secret: не длиннее 256 символов")
		}
		if len(c.Headers) > 10 {
			return invalid("config.headers: не больше 10 заголовков")
		}
		for k, v := range c.Headers {
			if !headerRe.MatchString(k) || reservedHeaders[strings.ToLower(k)] {
				return invalid("config.headers: недопустимый заголовок %q", k)
			}
			if len(v) > 1024 || strings.ContainsAny(v, "\r\n\x00") {
				return invalid("config.headers: недопустимое значение заголовка %q", k)
			}
		}
	case TypeSlack:
		u, err := checkURL(c.WebhookURL, true)
		if err != nil {
			return invalid("config.webhook_url: %v", err)
		}
		// Stored in canonical form: the HTTP client (and its errors) use
		// this form, so redaction matches what an error may quote.
		c.WebhookURL = u.String()
	case TypeBitrix24:
		u, err := checkURL(c.WebhookURL, true)
		if err != nil {
			return invalid("config.webhook_url: %v", err)
		}
		c.WebhookURL = u.String()
		if !strings.Contains(u.Path, "/rest/") {
			return invalid("config.webhook_url: ожидается адрес входящего вебхука вида https://portal.bitrix24.ru/rest/1/<ключ>/")
		}
		if !strings.HasSuffix(c.WebhookURL, "/") {
			c.WebhookURL += "/"
		}
		if !dialogIDRe.MatchString(c.DialogID) {
			return invalid("config.dialog_id: укажите id пользователя (например 1) или чата (chat123)")
		}
	default:
		return invalid("неизвестный тип канала %q", typ)
	}
	return nil
}

func checkURL(raw string, httpsOnly bool) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("адрес обязателен")
	}
	if len(raw) > 2048 {
		return nil, errors.New("адрес слишком длинный")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, errors.New("некорректный адрес")
	}
	if u.User != nil {
		return nil, errors.New("логин и пароль в адресе не допускаются")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && !httpsOnly:
	default:
		if httpsOnly {
			return nil, errors.New("допускается только https")
		}
		return nil, errors.New("допускаются только http и https")
	}
	return u, nil
}

// Seal encrypts the secret fields and returns the JSON to store.
func Seal(box *secrets.Box, typ string, c Config) (json.RawMessage, error) {
	if box == nil {
		return nil, errors.New("notify: secret storage is not configured")
	}
	for _, f := range fields[typ] {
		if !f.secret {
			continue
		}
		p := c.secretPtr(f.name)
		enc, err := box.Encrypt(*p)
		if err != nil {
			return nil, err
		}
		*p = enc
	}
	if typ == TypeWebhook && len(c.Headers) > 0 {
		h := make(map[string]string, len(c.Headers))
		for k, v := range c.Headers {
			enc, err := box.Encrypt(v)
			if err != nil {
				return nil, err
			}
			h[k] = enc
		}
		c.Headers = h
	}
	keep := Config{}
	for _, f := range fields[typ] {
		copyField(&keep, &c, f.name)
	}
	return json.Marshal(keep)
}

// Open decrypts a stored config.
func Open(box *secrets.Box, typ string, raw json.RawMessage) (Config, error) {
	var c Config
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &c); err != nil {
			return Config{}, err
		}
	}
	for _, f := range fields[typ] {
		if !f.secret {
			continue
		}
		p := c.secretPtr(f.name)
		if *p == "" {
			continue
		}
		if box == nil {
			return Config{}, errors.New("notify: secret storage is not configured")
		}
		dec, err := box.Decrypt(*p)
		if err != nil {
			return Config{}, err
		}
		*p = dec
	}
	if typ == TypeWebhook && len(c.Headers) > 0 {
		h := make(map[string]string, len(c.Headers))
		for k, v := range c.Headers {
			// Channels saved before header values became secret store
			// them in plain text; they are encrypted on the next save.
			if !strings.HasPrefix(v, encPrefix) {
				h[k] = v
				continue
			}
			if box == nil {
				return Config{}, errors.New("notify: secret storage is not configured")
			}
			dec, err := box.Decrypt(v)
			if err != nil {
				return Config{}, err
			}
			h[k] = dec
		}
		c.Headers = h
	}
	return c, nil
}

// encPrefix is the marker of values encrypted by internal/secrets.
const encPrefix = "enc:v1:"

func copyField(dst, src *Config, name string) {
	switch name {
	case "bot_token":
		dst.BotToken = src.BotToken
	case "chat_id":
		dst.ChatID = src.ChatID
	case "message_thread_id":
		dst.MessageThreadID = src.MessageThreadID
	case "url":
		dst.URL = src.URL
	case "secret":
		dst.Secret = src.Secret
	case "headers":
		dst.Headers = src.Headers
	case "webhook_url":
		dst.WebhookURL = src.WebhookURL
	case "dialog_id":
		dst.DialogID = src.DialogID
	}
}

// Public returns the config as shown by the API: plain fields as is,
// secret fields as {"set": bool}. raw is the stored (sealed) config.
func Public(typ string, raw json.RawMessage) map[string]any {
	var c Config
	_ = json.Unmarshal(raw, &c)
	out := map[string]any{}
	for _, f := range fields[typ] {
		if f.secret {
			out[f.name] = map[string]bool{"set": *c.secretPtr(f.name) != ""}
			continue
		}
		switch f.name {
		case "chat_id":
			out[f.name] = c.ChatID
		case "message_thread_id":
			if c.MessageThreadID != 0 {
				out[f.name] = c.MessageThreadID
			} else {
				out[f.name] = nil
			}
		case "url":
			out[f.name] = c.URL
		case "headers":
			// Header values are secret (Authorization, API keys).
			h := map[string]any{}
			for k, v := range c.Headers {
				h[k] = map[string]bool{"set": v != ""}
			}
			out[f.name] = h
		case "dialog_id":
			out[f.name] = c.DialogID
		}
	}
	return out
}

// ValidateEvents normalizes a channel's event list (default: scan_vulnerable).
func ValidateEvents(ev []string) ([]string, error) {
	if ev == nil {
		return []string{EventScanVulnerable}, nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, e := range ev {
		e = strings.TrimSpace(e)
		ok := false
		for _, k := range Events {
			ok = ok || k == e
		}
		if !ok {
			return nil, invalid("events: неизвестное событие %q (допустимо scan_vulnerable, policy_block, upstream_new_version)", e)
		}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, invalid("events: выберите хотя бы одно событие")
	}
	sort.Strings(out)
	return out, nil
}

// ValidateName checks a channel name.
func ValidateName(n string) (string, error) {
	n = strings.TrimSpace(n)
	if n == "" || utf8.RuneCountInString(n) > 100 || strings.ContainsAny(n, "\r\n\x00") {
		return "", invalid("name: от 1 до 100 символов в одну строку")
	}
	return n, nil
}

// ValidateMinScore checks a CVSS threshold.
func ValidateMinScore(v float64) (float64, error) {
	if math.IsNaN(v) || v < 0 || v > 10 {
		return 0, invalid("min_score: допустимо от 0 до 10")
	}
	return math.Round(v*10) / 10, nil
}
