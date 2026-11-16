package ratelimit

import (
	"io"
	"net/http"
	"time"
)

// Deadlines protects the server from slow clients without limiting how
// long a large transfer may take as a whole (blob uploads and downloads of
// many gigabytes are legitimate):
//
//   - bodyIdle: a request body must deliver data at least every bodyIdle
//     (slow-body / slowloris POST); the read deadline is moved forward on
//     every read and cleared once the body is consumed, so long server-side
//     work after the upload (scans, imports) is not cut off;
//   - writeIdle: every write of the response must complete within
//     writeIdle (clients that stop reading).
//
// Zero disables the respective deadline. The connection deadlines are set
// through http.ResponseController, so they also work behind the response
// wrappers that implement Unwrap.
func Deadlines(bodyIdle, writeIdle time.Duration, next http.Handler) http.Handler {
	if bodyIdle <= 0 && writeIdle <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if writeIdle > 0 {
			// A deadline left by the previous request on this connection
			// must not hit this one.
			_ = rc.SetWriteDeadline(time.Time{})
			dw := &deadlineWriter{ResponseWriter: w, rc: rc, idle: writeIdle}
			defer func() {
				// The server flushes buffered output after the handler.
				_ = rc.SetWriteDeadline(time.Now().Add(writeIdle))
			}()
			w = dw
		}
		if bodyIdle > 0 && r.Body != nil && r.Body != http.NoBody && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
			if rc.SetReadDeadline(time.Now().Add(bodyIdle)) == nil {
				r.Body = &deadlineBody{ReadCloser: r.Body, rc: rc, idle: bodyIdle}
			}
		}
		next.ServeHTTP(w, r)
	})
}

type deadlineBody struct {
	io.ReadCloser
	rc   *http.ResponseController
	idle time.Duration
	done bool
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	if b.done {
		return b.ReadCloser.Read(p)
	}
	n, err := b.ReadCloser.Read(p)
	switch {
	case err == io.EOF:
		// Consumed: clear the deadline so that the server's background
		// read (which cancels the request context on error) does not time
		// out while the handler is still working. After another error
		// (a timeout) the deadline stays, so that the server's discarding
		// of the unread body fails fast as well.
		b.done = true
		_ = b.rc.SetReadDeadline(time.Time{})
	case err != nil:
		b.done = true
	case n > 0:
		_ = b.rc.SetReadDeadline(time.Now().Add(b.idle))
	}
	return n, err
}

type deadlineWriter struct {
	http.ResponseWriter
	rc   *http.ResponseController
	idle time.Duration
}

func (d *deadlineWriter) Write(p []byte) (int, error) {
	_ = d.rc.SetWriteDeadline(time.Now().Add(d.idle))
	return d.ResponseWriter.Write(p)
}

func (d *deadlineWriter) Flush() {
	_ = d.rc.SetWriteDeadline(time.Now().Add(d.idle))
	_ = d.rc.Flush()
}

func (d *deadlineWriter) Unwrap() http.ResponseWriter { return d.ResponseWriter }
