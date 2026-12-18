package perf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"
)

type Scenario struct {
	OverviewTiming                    bool
	Role, Series, Phase, Route        string
	Token                             string `json:"-"`
	Clients, Warmup, Repeats, SizeMiB int
	Duration                          time.Duration
	Write                             bool
	Manifest                          Manifest
}

type perfClient struct {
	stack *Stack
	sc    Scenario
	id    int
	http  *http.Client
	token string
	emit  func(Sample)
}

func serialEmitter(emit func(Sample)) func(Sample) {
	var mu sync.Mutex
	return func(v Sample) { mu.Lock(); defer mu.Unlock(); emit(v) }
}

func newClient(s *Stack, sc Scenario, id int, emit func(Sample)) (*perfClient, error) {
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("benchmark requires a loopback stack")
	}
	if sc.Role != "admin" && sc.Role != "restricted" {
		return nil, errors.New("invalid benchmark role")
	}
	tr := &http.Transport{DisableCompression: true, IdleConnTimeout: 90 * time.Second, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext}
	client := &http.Client{Transport: tr, Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &perfClient{stack: s, sc: sc, id: id, http: client, token: sc.Token, emit: emit}, nil
}

func (c *perfClient) sample(name string, start time.Time) Sample {
	return Sample{Profile: c.stack.Config.Profile, Series: c.sc.Series, Role: c.sc.Role, Phase: c.sc.Phase, Scenario: name, Client: c.id, StartNS: start.UnixNano(), DurationNS: time.Since(start).Nanoseconds()}
}

type exchange struct {
	name, method, path, media string
	body                      io.Reader
	size                      int64
	status                    int
	allowMissing              bool
	consume                   func(*http.Response) error
}

func (c *perfClient) do(ctx context.Context, x exchange) error {
	req, err := http.NewRequestWithContext(ctx, x.method, c.stack.URL+x.path, x.body)
	if err != nil {
		return errors.New("invalid benchmark request")
	}
	var upload *countReader
	if x.size > 0 {
		upload = &countReader{ReadCloser: req.Body}
		req.Body = upload
		req.ContentLength = x.size
	}
	if x.media != "" {
		req.Header.Set("Content-Type", x.media)
	}
	if strings.HasPrefix(x.path, "/v2/") {
		req.SetBasicAuth(fixtureCredentials(c.stack, c.sc.Role))
		req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	} else if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	var first atomic.Int64
	start := time.Now()
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotFirstResponseByte: func() { first.CompareAndSwap(0, time.Since(start).Nanoseconds()) }}))
	res, err := c.http.Do(req)
	v := c.sample(x.name, start)
	if err != nil {
		v.Error = "transport"
		if errors.Is(err, context.DeadlineExceeded) {
			v.Error = "timeout"
		}
		if errors.Is(err, context.Canceled) {
			v.Error = "cancelled"
		}
	} else {
		v.Status = res.StatusCode
		count := &countReader{ReadCloser: res.Body}
		res.Body = count
		if res.StatusCode == x.status {
			if x.consume != nil && x.consume(res) != nil {
				v.Error = "invalid_body"
			}
		} else if !x.allowMissing || res.StatusCode != http.StatusNotFound {
			v.Error = "status"
		}
		if _, err = io.Copy(io.Discard, res.Body); err != nil && v.Error == "" {
			v.Error = "read"
		}
		res.Body.Close()
		v.Bytes = count.n.Load()
		if !count.last.IsZero() {
			v.DurationNS = count.last.Sub(start).Nanoseconds()
		}
	}
	if upload != nil {
		v.Bytes = upload.n.Load()
		if v.Error == "" && v.Bytes != x.size {
			v.Error = "short_upload"
		}
	}
	v.FirstByteNS = first.Load()
	if x.name != "" || v.Error != "" {
		c.emit(v)
	}
	if v.Error != "" {
		return fmt.Errorf("%s: %s (HTTP %d)", x.name, v.Error, v.Status)
	}
	return nil
}

type countReader struct {
	io.ReadCloser
	n    atomic.Int64
	last time.Time
}

func (r *countReader) Read(b []byte) (int, error) {
	n, err := r.ReadCloser.Read(b)
	if n > 0 {
		r.last = time.Now()
		r.n.Add(int64(n))
	}
	return n, err
}

func (c *perfClient) login(ctx context.Context) error {
	user, pw := fixtureCredentials(c.stack, c.sc.Role)
	raw, _ := json.Marshal(map[string]string{"username": user, "password": pw})
	c.token = ""
	return c.do(ctx, exchange{name: "login", method: "POST", path: "/api/v1/auth/login", media: "application/json", body: bytes.NewReader(raw), status: 200, consume: func(r *http.Response) error {
		var v struct{ Token string }
		if json.NewDecoder(r.Body).Decode(&v) != nil || v.Token == "" {
			return errors.New("missing token")
		}
		c.token = v.Token
		return nil
	}})
}

func PrepareSession(ctx context.Context, s *Stack, role string) (string, error) {
	c, err := newClient(s, Scenario{Role: role}, 0, func(Sample) {})
	if err != nil {
		return "", err
	}
	defer c.http.CloseIdleConnections()
	err = c.login(ctx)
	return c.token, err
}

var routes = []string{"me", "projects", "groups", "ecosystems", "stats", "project"}

func (c *perfClient) read(ctx context.Context, route string) error {
	path := route
	switch route {
	case "login":
		return c.login(ctx)
	case "stats":
		path = "stats/overview"
	case "project":
		path = "projects/" + fixtureName(0)
	case "me", "projects", "groups", "ecosystems":
	default:
		return errors.New("unknown API route")
	}
	return c.do(ctx, exchange{name: route, method: "GET", path: "/api/v1/" + path, status: 200, consume: func(r *http.Response) error {
		body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
		if err != nil {
			return err
		}
		user, _ := fixtureCredentials(c.stack, c.sc.Role)
		switch route {
		case "me", "project", "stats":
			var data struct{ Name, Scope string }
			scope := "projects"
			if c.sc.Role == "admin" {
				scope = "global"
			}
			if json.Unmarshal(body, &data) == nil && ((route == "me" && data.Name == user) || (route == "project" && data.Name == fixtureName(0)) || (route == "stats" && data.Scope == scope)) {
				return nil
			}
		case "groups", "ecosystems", "projects":
			var data []fixtureRow
			if json.Unmarshal(body, &data) != nil || data == nil {
				break
			}
			if route == "groups" {
				return nil
			}
			if len(data) == 0 {
				break
			}
			if route == "ecosystems" {
				return nil
			}
			m := c.sc.Manifest
			if len(m.Counts) == 0 {
				return errors.New("project manifest required")
			}
			if c.sc.Write {
				for i := range data {
					if data[i].Name == fixtureName(0) && data[i].Count >= m.Counts[data[i].Name] {
						data[i].Count = m.Counts[data[i].Name]
					}
				}
			}
			return verifyRows(data, m, c.sc.Role)
		}
		return errors.New("unexpected response")
	}})
}

func (c *perfClient) cycle(ctx context.Context) error {
	if c.sc.Route != "" {
		return c.read(ctx, c.sc.Route)
	}
	for _, route := range routes {
		if err := c.read(ctx, route); err != nil {
			return err
		}
	}
	return nil
}

func prepareClients(ctx context.Context, s *Stack, sc Scenario, emit func(Sample)) ([]*perfClient, error) {
	if sc.Clients < 0 || sc.Clients > 50 || sc.Warmup < 0 || sc.Duration < 0 || sc.Repeats < 0 || sc.Token != "" && sc.Clients > 1 {
		return nil, errors.New("invalid traffic settings")
	}
	clients := make([]*perfClient, sc.Clients)
	var g errgroup.Group
	for i := range clients {
		g.Go(func() error {
			c, err := newClient(s, sc, i, emit)
			if err != nil {
				return err
			}
			clients[i] = c
			c.emit = func(v Sample) {
				if v.Error != "" {
					emit(v)
				}
			}
			defer func() { c.emit = emit }()
			if c.token == "" && sc.Route != "login" {
				if err = c.login(ctx); err != nil {
					return err
				}
			}
			for range sc.Warmup {
				if err = c.cycle(ctx); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		closeClients(clients)
		return nil, err
	}
	return clients, nil
}
func closeClients(cs []*perfClient) {
	for _, c := range cs {
		if c != nil {
			c.http.CloseIdleConnections()
		}
	}
}

func RunHTTP(ctx context.Context, s *Stack, sc Scenario, emit func(Sample)) error {
	return withHTTPClients(ctx, s, sc, emit, func(run func() error) error { return run() })
}

func withHTTPClients(ctx context.Context, s *Stack, sc Scenario, emit func(Sample), measure func(func() error) error) error {
	if sc.Clients == 0 {
		sc.Clients = 1
	}
	emit = serialEmitter(emit)
	clients, err := prepareClients(ctx, s, sc, emit)
	if err != nil {
		return err
	}
	defer closeClients(clients)
	return measure(func() error {
		var g errgroup.Group
		stop := make(chan struct{})
		var writer errgroup.Group
		if sc.Write {
			writer.Go(func() error { return writeVersions(ctx, s, sc, stop, emit) })
		}
		until := time.Now().Add(sc.Duration)
		for _, c := range clients {
			g.Go(func() error {
				for i := 0; ; i++ {
					if sc.Duration > 0 && i > 0 && !time.Now().Before(until) || sc.Duration == 0 && i >= max(1, sc.Repeats) {
						return nil
					}
					if err := c.cycle(ctx); err != nil {
						return err
					}
				}
			})
		}
		err := g.Wait()
		close(stop)
		return errors.Join(err, writer.Wait(), ctx.Err())
	})
}

func RunBackground(ctx context.Context, s *Stack, sc Scenario, emit func(Sample)) (func() error, error) {
	emit = serialEmitter(emit)
	clients, err := prepareClients(ctx, s, sc, emit)
	if err != nil {
		return nil, err
	}
	stop := make(chan struct{})
	var g errgroup.Group
	for _, c := range clients {
		g.Go(func() error {
			defer c.http.CloseIdleConnections()
			for {
				select {
				case <-stop:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				default:
				}
				if err := c.cycle(ctx); err != nil {
					return err
				}
			}
		})
	}
	if sc.Write {
		g.Go(func() error { return writeVersions(ctx, s, sc, stop, emit) })
	}
	return sync.OnceValue(func() error { close(stop); return g.Wait() }), nil
}
