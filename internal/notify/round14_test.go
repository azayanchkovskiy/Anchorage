package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"anchorage/internal/secrets"
	"anchorage/internal/store"
)

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// L1: deliveries of a global channel are logged in the global scope (not
// in the project log), and the receiver's response body is never stored.
func TestGlobalChannelLogScopeAndNoResponseBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"echo":"Authorization: Bearer internal-token","debug":"10.0.0.7"}`))
	}))
	defer srv.Close()
	e := newEnv(t, true, "")
	e.channel(false, TypeWebhook, Config{URL: srv.URL + "/global"}, 0)
	own := e.channel(true, TypeWebhook, Config{URL: srv.URL + "/own"}, 0)
	ctx := context.Background()
	if err := e.svc.HandleScanFinished(ctx, e.rep.ID); err != nil {
		t.Fatal(err)
	}
	all := e.log()
	if len(all) != 2 {
		t.Fatalf("log %+v", all)
	}
	for _, l := range all {
		if l.Status != store.NotifyFailed || l.Error != "HTTP 403 Forbidden" {
			t.Fatalf("error must be the status line only: %+v", l)
		}
		if l.ContextProjectID == nil || *l.ContextProjectID != e.proj.ID {
			t.Fatalf("context project: %+v", l)
		}
		if (l.ChannelID == own.ID) != (l.ProjectID != nil) {
			t.Fatalf("scope: %+v", l)
		}
	}
	proj, _ := e.d.Store.ListNotifyLog(ctx, &e.proj.ID, 100)
	if len(proj) != 1 || proj[0].ChannelID != own.ID {
		t.Fatalf("project log shows global channel deliveries: %+v", proj)
	}
	// Dedupe still works for the global channel (logged with project NULL).
	if err := e.svc.HandleScanFinished(ctx, e.rep.ID); err != nil {
		t.Fatal(err)
	}
}

// L1/L2: transport errors keep only the cause of a *url.Error, and secret
// URLs are redacted in every form, also when stored non-canonically.
func TestRedactionNonCanonicalURLs(t *testing.T) {
	raw := "HTTPS://hooks.example.com/services/T0/B0/sec ret+key"
	c := Config{WebhookURL: raw}
	if err := c.Validate(TypeSlack, true); err != nil {
		t.Fatal(err)
	}
	if c.WebhookURL != "https://hooks.example.com/services/T0/B0/sec%20ret+key" {
		t.Fatalf("not canonical: %q", c.WebhookURL)
	}
	b := Config{WebhookURL: "https://portal.example.ru/rest/1/k%65y value", DialogID: "1"}
	if err := b.Validate(TypeBitrix24, true); err != nil || b.WebhookURL != "https://portal.example.ru/rest/1/key%20value/" {
		t.Fatalf("bitrix canonical: %q %v", b.WebhookURL, err)
	}
	// A channel stored before canonicalization keeps the raw form.
	legacy := Config{WebhookURL: raw}
	for _, msg := range []string{
		`Post "https://hooks.example.com/services/T0/B0/sec%20ret+key": dial tcp: i/o timeout`,
		`Post "` + raw + `": EOF`,
		`path /services/T0/B0/sec%20ret+key not found`,
	} {
		got := redact(errors.New(msg), legacy.secretValues()).Error()
		if strings.Contains(got, "sec%20ret") || strings.Contains(got, "sec ret") {
			t.Fatalf("not redacted: %q", got)
		}
	}
	// *url.Error: the URL is dropped, the cause kept.
	ue := &urlErr{}
	got := redact(ue.make(), nil).Error()
	if strings.Contains(got, "T0/B0") || !strings.Contains(got, "connection refused") {
		t.Fatalf("url.Error: %q", got)
	}
	// End to end: a Slack channel whose host refuses connections.
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	e := newEnv(t, true, "")
	e.svc.Retries = 0
	ch := &store.NotifyChannel{ID: 1, Type: TypeSlack}
	cfg := Config{WebhookURL: strings.Replace(u, "http://", "HTTP://", 1) + "/services/T0/B0/sec ret"}
	ch.Config, _ = Seal(e.d.Secrets, TypeSlack, cfg) // stored raw (legacy)
	err := e.svc.Send(context.Background(), ch, &Message{Event: EventTest, Test: true, Summary: map[string]int{}})
	if err == nil || strings.Contains(err.Error(), "sec") || strings.Contains(err.Error(), "T0") {
		t.Fatalf("send error leaks the URL: %v", err)
	}
}

type urlErr struct{}

func (urlErr) make() error {
	_, err := http.Get("http://127.0.0.1:1/services/T0/B0/x") // nothing listens on port 1
	return err
}

// I1: webhook header values are secret: sealed, shown as {"set": true},
// kept on update when omitted or sent back as the placeholder.
func TestWebhookHeaderValuesSecret(t *testing.T) {
	box, _ := secrets.New("k")
	in := map[string]json.RawMessage{"url": json.RawMessage(`"https://example.com/h"`),
		"headers": json.RawMessage(`{"Authorization":"Bearer top-secret-value","X-Team":"sec"}`)}
	c, err := Merge(TypeWebhook, Config{}, in)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Seal(box, TypeWebhook, c)
	if err != nil || strings.Contains(string(raw), "top-secret-value") || strings.Contains(string(raw), `"sec"`) {
		t.Fatalf("header values stored in plain text: %s %v", raw, err)
	}
	pub, _ := json.Marshal(Public(TypeWebhook, raw))
	if strings.Contains(string(pub), "top-secret") || !strings.Contains(string(pub), `"Authorization":{"set":true}`) {
		t.Fatalf("public: %s", pub)
	}
	old, err := Open(box, TypeWebhook, raw)
	if err != nil || old.Headers["Authorization"] != "Bearer top-secret-value" {
		t.Fatalf("open: %+v %v", old, err)
	}
	// Omitted: all kept. Placeholder: kept. Missing name: removed. New value: replaced.
	c1, err := Merge(TypeWebhook, old, map[string]json.RawMessage{"url": json.RawMessage(`"https://example.com/other"`)})
	if err != nil || len(c1.Headers) != 2 {
		t.Fatalf("omitted: %+v %v", c1, err)
	}
	c2, err := Merge(TypeWebhook, old, map[string]json.RawMessage{"headers": json.RawMessage(`{"Authorization":{"set":true},"X-New":"v"}`)})
	if err != nil || c2.Headers["Authorization"] != "Bearer top-secret-value" || c2.Headers["X-New"] != "v" || len(c2.Headers) != 2 {
		t.Fatalf("placeholder: %+v %v", c2, err)
	}
	if _, err := Merge(TypeWebhook, old, map[string]json.RawMessage{"headers": json.RawMessage(`{"X-Unknown":{"set":true}}`)}); err == nil {
		t.Fatal("placeholder for an unknown header accepted")
	}
	// Channels saved before this change hold plain-text values.
	legacy := json.RawMessage(`{"url":"https://example.com/h","headers":{"X-A":"plain"}}`)
	lc, err := Open(box, TypeWebhook, legacy)
	if err != nil || lc.Headers["X-A"] != "plain" {
		t.Fatalf("legacy headers: %+v %v", lc, err)
	}
}

// I2: changing the receiver's origin requires entering the signing secret
// and header values again.
func TestWebhookOriginChangeRequiresSecrets(t *testing.T) {
	old := Config{URL: "https://hooks.example.com/a", Secret: "s", Headers: map[string]string{"Authorization": "Bearer x"}}
	m := func(js string) map[string]json.RawMessage {
		var r map[string]json.RawMessage
		if err := json.Unmarshal([]byte(js), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	// Same origin, other path: fine.
	if _, err := Merge(TypeWebhook, old, m(`{"url":"https://HOOKS.example.com/b"}`)); err != nil {
		t.Fatalf("same origin refused: %v", err)
	}
	for _, js := range []string{
		`{"url":"https://evil.example.net/a"}`,
		`{"url":"https://evil.example.net/a","secret":{"set":true},"headers":{"Authorization":"new"}}`,
		`{"url":"http://hooks.example.com/a","headers":{}}`,                                                // scheme change
		`{"url":"https://hooks.example.com:8443/a","secret":"n","headers":{"Authorization":{"set":true}}}`, // port change, header kept
	} {
		if _, err := Merge(TypeWebhook, old, m(js)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s accepted: %v", js, err)
		}
	}
	c, err := Merge(TypeWebhook, old, m(`{"url":"https://new.example.net/a","secret":"fresh","headers":{"Authorization":"Bearer y"}}`))
	if err != nil || c.Secret != "fresh" || c.Headers["Authorization"] != "Bearer y" {
		t.Fatalf("re-entered: %+v %v", c, err)
	}
	c, err = Merge(TypeWebhook, old, m(`{"url":"https://new.example.net/a","secret":"","headers":null}`))
	if err != nil || c.Secret != "" || c.Headers != nil {
		t.Fatalf("cleared: %+v %v", c, err)
	}
}

// I2: timestamped signature, replay window, delivery id stable across
// retries while every attempt is signed with its own timestamp.
func TestSignatureReplayProtection(t *testing.T) {
	body := []byte(`{"a":1}`)
	now := time.Unix(1_800_000_000, 0)
	sig := Sign("k", now.Unix(), body)
	if err := Verify("k", sig, body, now.Add(4*time.Minute), 0); err != nil {
		t.Fatalf("valid signature refused: %v", err)
	}
	if err := Verify("k", sig, body, now.Add(6*time.Minute), 0); !errors.Is(err, ErrStaleSignature) {
		t.Fatalf("replayed signature accepted: %v", err)
	}
	if err := Verify("k", sig, []byte(`{"a":2}`), now, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered body accepted: %v", err)
	}
	// Moving the timestamp invalidates the HMAC.
	forged := "t=" + strconv.FormatInt(now.Unix()+600, 10) + sig[strings.Index(sig, ","):]
	if err := Verify("k", forged, body, now.Add(10*time.Minute), 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("forged timestamp accepted: %v", err)
	}
	if err := Verify("k", "sha256=abcd", body, now, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatal("old format accepted")
	}

	wh := &recorder{plan: []int{500}}
	srv := httptest.NewServer(http.HandlerFunc(wh.handler))
	defer srv.Close()
	e := newEnv(t, true, "")
	clock := now
	e.svc.Now = func() time.Time { clock = clock.Add(30 * time.Second); return clock }
	e.channel(true, TypeWebhook, Config{URL: srv.URL, Secret: "k"}, 0)
	if err := e.svc.HandleScanFinished(context.Background(), e.rep.ID); err != nil {
		t.Fatal(err)
	}
	if wh.count() != 2 {
		t.Fatalf("hits %d", wh.count())
	}
	a, b := wh.hits[0], wh.hits[1]
	id := a.header.Get("X-Anchorage-Delivery")
	if !uuidRe.MatchString(id) || b.header.Get("X-Anchorage-Delivery") != id {
		t.Fatalf("delivery ids %q %q", id, b.header.Get("X-Anchorage-Delivery"))
	}
	sa, sb := a.header.Get("X-Anchorage-Signature"), b.header.Get("X-Anchorage-Signature")
	if sa == sb || Verify("k", sb, b.body, clock, 0) != nil {
		t.Fatalf("retry signatures %q %q", sa, sb)
	}
	if c := (Config{URL: "https://example.com/", Headers: map[string]string{"X-Anchorage-Delivery": "x"}}); c.Validate(TypeWebhook, true) == nil {
		t.Fatal("reserved X-Anchorage-Delivery header accepted")
	}
}
