package upstream

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// freezeProxy is a TCP relay that can "freeze" the connections it already
// carries: bytes stop flowing in both directions, the sockets stay open
// (no RST, no FIN). New connections are relayed normally. This is how a
// connection looks when it stalls somewhere on the network path.
type freezeProxy struct {
	ln     net.Listener
	target string

	mu     sync.Mutex
	frozen []chan struct{} // closed: stop relaying this connection
	live   []chan struct{}
	conns  []net.Conn
}

func newFreezeProxy(t *testing.T, target string) *freezeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &freezeProxy{ln: ln, target: target}
	go p.serve()
	t.Cleanup(p.close)
	return p
}

func (p *freezeProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		u, err := net.Dial("tcp", p.target)
		if err != nil {
			c.Close()
			continue
		}
		stop := make(chan struct{})
		p.mu.Lock()
		p.live = append(p.live, stop)
		p.conns = append(p.conns, c, u)
		p.mu.Unlock()
		go relay(u, c, stop)
		go relay(c, u, stop)
	}
}

// relay copies src → dst until stop is closed; after that it reads and drops
// nothing: it just stops reading, so the peer's writes pile up unanswered.
func relay(dst, src net.Conn, stop chan struct{}) {
	buf := make([]byte, 32<<10)
	for {
		select {
		case <-stop:
			return
		default:
		}
		_ = src.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, err := src.Read(buf)
		if n > 0 {
			select {
			case <-stop:
				return
			default:
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
	}
}

// freeze stalls every connection relayed so far.
func (p *freezeProxy) freeze() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.live {
		close(s)
	}
	p.frozen = append(p.frozen, p.live...)
	p.live = nil
}

func (p *freezeProxy) close() {
	p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
}

func stallClient(t *testing.T, srv *httptest.Server, proxyAddr string, h2 *http.HTTP2Config) *http.Client {
	t.Helper()
	base := srv.Client().Transport.(*http.Transport)
	tlsCfg := base.TLSClientConfig.Clone()
	tlsCfg.NextProtos = []string{"h2"}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", proxyAddr)
		},
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: 2 * time.Second,
		HTTP2:                 h2,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func getOK(c *http.Client, url string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

func stallServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "want HTTP/2", http.StatusHTTPVersionNotSupported)
			return
		}
		_, _ = io.WriteString(w, `{"name":"pkg"}`)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{NextProtos: []string{"h2"}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// Without a health check the stalled HTTP/2 connection keeps being reused:
// every later request fails too (reproduces the stalled-connection incident).
func TestHTTP2StalledConnWithoutHealthCheck(t *testing.T) {
	srv := stallServer(t)
	p := newFreezeProxy(t, srv.Listener.Addr().String())
	c := stallClient(t, srv, p.ln.Addr().String(), nil)

	if err := getOK(c, srv.URL, 2*time.Second); err != nil {
		t.Fatalf("warm-up request: %v", err)
	}
	p.freeze()
	for i := 0; i < 3; i++ {
		if err := getOK(c, srv.URL, 700*time.Millisecond); err == nil {
			t.Fatalf("request %d after freeze succeeded; expected the stalled connection to be reused", i)
		}
	}
}

// With the health check the stalled connection is closed after the PING goes
// unanswered, and new requests go over a fresh connection.
func TestHTTP2StalledConnHealthCheckRecovers(t *testing.T) {
	srv := stallServer(t)
	p := newFreezeProxy(t, srv.Listener.Addr().String())
	c := stallClient(t, srv, p.ln.Addr().String(), &http.HTTP2Config{
		SendPingTimeout: 200 * time.Millisecond,
		PingTimeout:     200 * time.Millisecond,
	})

	if err := getOK(c, srv.URL, 2*time.Second); err != nil {
		t.Fatalf("warm-up request: %v", err)
	}
	p.freeze()

	deadline := time.Now().Add(5 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		if last = getOK(c, srv.URL, 700*time.Millisecond); last == nil {
			return
		}
	}
	t.Fatalf("no request succeeded within 5s after the connection stalled: %v", last)
}

func TestHTTP2HealthEnabled(t *testing.T) {
	h := HTTP2Health()
	if h.SendPingTimeout <= 0 || h.PingTimeout <= 0 {
		t.Fatalf("HTTP/2 health check disabled: %+v", h)
	}
	if NewClient(true, 0).Transport.(*http.Transport).HTTP2 == nil {
		t.Fatal("NewClient: HTTP2 health config not set")
	}
}
