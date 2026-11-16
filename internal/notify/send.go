package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const userAgent = "Anchorage-Notifier/1"

// DefaultTelegramAPI is the Telegram Bot API base URL.
const DefaultTelegramAPI = "https://api.telegram.org"

// permanentError is a delivery failure that retrying cannot fix (4xx).
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// SignatureTolerance is the replay window receivers should accept: a
// signature whose timestamp differs from their clock by more is refused.
const SignatureTolerance = 5 * time.Minute

func mac(secret string, t int64, body []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(t, 10)))
	m.Write([]byte{'.'})
	m.Write(body)
	return m.Sum(nil)
}

// Sign returns the X-Anchorage-Signature header value of a webhook body
// sent at unix time t: "t=<t>,v1=<hex HMAC-SHA256(secret, "<t>." + body)>".
// The timestamp is signed so that a captured request cannot be replayed
// later (receivers check it is within SignatureTolerance).
func Sign(secret string, t int64, body []byte) string {
	return "t=" + strconv.FormatInt(t, 10) + ",v1=" + hex.EncodeToString(mac(secret, t, body))
}

// Errors of Verify.
var (
	ErrBadSignature   = errors.New("invalid signature")
	ErrStaleSignature = errors.New("signature timestamp outside the tolerance window")
)

// Verify checks an X-Anchorage-Signature header value against body at time
// now (reference implementation for receivers written in Go): the HMAC is
// compared in constant time and the timestamp must be within tolerance of
// now (tolerance <= 0: SignatureTolerance).
func Verify(secret, header string, body []byte, now time.Time, tolerance time.Duration) error {
	if tolerance <= 0 {
		tolerance = SignatureTolerance
	}
	var ts string
	var sigs [][]byte
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			ts = v
		case "v1":
			if b, err := hex.DecodeString(v); err == nil {
				sigs = append(sigs, b)
			}
		}
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(sigs) == 0 {
		return ErrBadSignature
	}
	want := mac(secret, t, body)
	ok := false
	for _, sg := range sigs {
		ok = hmac.Equal(sg, want) || ok
	}
	if !ok {
		return ErrBadSignature
	}
	if d := now.Sub(time.Unix(t, 0)); d > tolerance || d < -tolerance {
		return ErrStaleSignature
	}
	return nil
}

// newDeliveryID returns a random UUID (version 4) for X-Anchorage-Delivery.
func newDeliveryID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// request is one HTTP delivery.
type request struct {
	url     string
	body    []byte
	headers map[string]string
	secret  string                              // webhook: sign every attempt with its own timestamp
	check   func(status int, body []byte) error // nil: 2xx is success
	trusted bool                                // skip the private address guard (configured Telegram API)
}

// build turns a message into the HTTP request for the channel type.
func (s *Service) build(typ string, c Config, m *Message) (*request, error) {
	switch typ {
	case TypeTelegram:
		payload := map[string]any{"chat_id": c.ChatID, "text": m.TelegramText(), "parse_mode": "HTML", "disable_web_page_preview": true}
		if c.MessageThreadID != 0 {
			payload["message_thread_id"] = c.MessageThreadID
		}
		b, _ := json.Marshal(payload)
		return &request{url: s.telegramBase() + "/bot" + c.BotToken + "/sendMessage", body: b, check: telegramCheck,
			trusted: s.telegramTrusted()}, nil
	case TypeSlack:
		return &request{url: c.WebhookURL, body: m.SlackPayload()}, nil
	case TypeBitrix24:
		b, _ := json.Marshal(map[string]any{"DIALOG_ID": c.DialogID, "MESSAGE": m.BitrixText()})
		u := c.WebhookURL
		if !strings.HasSuffix(u, "/") {
			u += "/"
		}
		return &request{url: u + "im.message.add.json", body: b, check: bitrixCheck}, nil
	case TypeWebhook:
		body := m.WebhookBody()
		h := map[string]string{}
		for k, v := range c.Headers {
			h[k] = v
		}
		ev := m.Event
		if m.Test {
			ev = EventTest
		}
		h["X-Anchorage-Event"] = ev
		// One id per delivery, the same for its retries: receivers use it
		// to drop duplicates.
		h["X-Anchorage-Delivery"] = newDeliveryID()
		return &request{url: c.URL, body: body, headers: h, secret: c.Secret}, nil
	}
	return nil, fmt.Errorf("unknown channel type %q", typ)
}

func telegramCheck(status int, body []byte) error {
	var r struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.Unmarshal(body, &r)
	if status/100 == 2 && r.OK {
		return nil
	}
	msg := sanitize(r.Description)
	if msg == "" {
		msg = http.StatusText(status)
	}
	err := fmt.Errorf("telegram: HTTP %d: %s", status, msg)
	if status == http.StatusTooManyRequests || status >= 500 {
		return err
	}
	return &permanentError{err}
}

func bitrixCheck(status int, body []byte) error {
	var r struct {
		Result any    `json:"result"`
		Error  string `json:"error"`
		Desc   string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &r)
	if status/100 == 2 && r.Error == "" && r.Result != nil {
		return nil
	}
	msg := sanitize(r.Error + " " + r.Desc)
	if msg == "" {
		msg = http.StatusText(status)
	}
	err := fmt.Errorf("bitrix24: HTTP %d: %s", status, msg)
	if status == http.StatusTooManyRequests || status >= 500 {
		return err
	}
	return &permanentError{err}
}

// deliver sends req with retries (Retries after the first attempt, waiting
// Backoff[i] between them). Every attempt has its own Timeout.
func (s *Service) deliver(ctx context.Context, req *request, secretsToHide []string) error {
	var err error
	for attempt := 0; attempt <= s.Retries; attempt++ {
		if attempt > 0 {
			wait := time.Second
			if len(s.Backoff) > 0 {
				wait = s.Backoff[min(attempt-1, len(s.Backoff)-1)]
			}
			select {
			case <-ctx.Done():
				return redact(ctx.Err(), secretsToHide)
			case <-time.After(wait):
			}
		}
		err = s.once(ctx, req)
		var perm *permanentError
		if err == nil || errors.As(err, &perm) || ctx.Err() != nil {
			break
		}
	}
	return redact(err, secretsToHide)
}

func (s *Service) once(ctx context.Context, req *request) error {
	actx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	hr, err := http.NewRequestWithContext(actx, http.MethodPost, req.url, bytes.NewReader(req.body))
	if err != nil {
		return &permanentError{stripURL(err)}
	}
	hr.Header.Set("Content-Type", "application/json; charset=utf-8")
	hr.Header.Set("User-Agent", userAgent)
	for k, v := range req.headers {
		hr.Header.Set(k, v)
	}
	if req.secret != "" {
		hr.Header.Set("X-Anchorage-Signature", Sign(req.secret, s.Now().Unix(), req.body))
	}
	client := s.client
	if req.trusted || s.allowPrivate() {
		client = s.trustedClient
	}
	resp, err := client.Do(hr)
	if err != nil {
		err = stripURL(err)
		if errors.Is(err, errForbiddenAddr) {
			return &permanentError{err}
		}
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if req.check != nil {
		return req.check(resp.StatusCode, body)
	}
	if resp.StatusCode/100 == 2 {
		return nil
	}
	// Only the status line: the receiver's response body may echo request
	// data or internal details and is never stored.
	err = fmt.Errorf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return err
	}
	return &permanentError{err}
}

// redact removes secret values (bot token, webhook URLs) from an error
// message: transport errors quote the request URL.
func redact(err error, hide []string) error {
	if err == nil {
		return nil
	}
	msg := stripURL(err).Error()
	for _, h := range hide {
		if h != "" {
			msg = strings.ReplaceAll(msg, h, "***")
		}
	}
	return errors.New(clip(msg, 500))
}

// stripURL replaces a *url.Error (which quotes the request URL: Telegram
// bot token, Slack and Bitrix24 keys) with its operation and cause.
func stripURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

// sanitize keeps an error text from a well-known API (Telegram
// "description", Bitrix24 "error") short and printable on one line.
func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	return clip(strings.Join(strings.Fields(s), " "), 200)
}
