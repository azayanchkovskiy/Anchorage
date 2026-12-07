package upstream

import (
	"net/http"
	"time"
)

// HTTP/2 health check for upstream connections.
//
// Go multiplexes every request to one host over a single HTTP/2 connection.
// If that TCP connection stalls on the network (packets stop flowing, no RST
// or FIN arrives), the transport keeps sending new requests into it, and each
// one fails on its own timeout until traffic stops and the idle timeout
// closes the connection. Seen in the field: an `npm ci` burst through the npm
// caching proxy got 504 on every request for 15 minutes, while new connections
// to the same registry worked.
//
// With a health check, the transport sends a PING after h2PingAfter of
// silence on the connection and closes it if the PING is not answered within
// h2PingTimeout. New requests then open a fresh connection.
const (
	h2PingAfter      = 5 * time.Second
	h2PingTimeout    = 5 * time.Second
	h2WriteByteLimit = 15 * time.Second
)

// HTTP2Health returns the HTTP/2 settings for upstream clients: connection
// health check with PING and a write timeout. Set it as http.Transport.HTTP2.
func HTTP2Health() *http.HTTP2Config {
	return &http.HTTP2Config{
		SendPingTimeout:  h2PingAfter,
		PingTimeout:      h2PingTimeout,
		WriteByteTimeout: h2WriteByteLimit,
	}
}
