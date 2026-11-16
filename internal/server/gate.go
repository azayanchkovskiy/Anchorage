package server

import (
	"net/http"
	"strings"

	"anchorage/internal/app"
	"anchorage/internal/auth"
)

// loginGate answers 401 to anonymous callers of the web panel's REST API
// (/api/v1/..., /ui/docs) unless ui.anonymous_browse is set. The sign-in
// endpoints, the session check and the reduced system information the
// login window needs stay open. Registry and package protocols (/v2/,
// /repository/...) are not affected: public images and packages are still
// pulled anonymously. It runs inside auth.Middleware (the principal is set).
func loginGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gated(r.URL.Path) && !auth.FromContext(r.Context()).Authenticated() {
			// The web UI (X-Requested-With) gets no Basic challenge, so the
			// browser shows the login window, not its own dialog.
			if r.Header.Get("X-Requested-With") == "" {
				auth.Challenge(w)
			}
			app.WriteError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// gated reports whether an anonymous request to path needs a login.
func gated(path string) bool {
	switch {
	case path == "/ui/docs" || strings.HasPrefix(path, "/ui/docs/"):
		return true
	case !strings.HasPrefix(path, "/api/v1/") && path != "/api/v1":
		return false
	case path == "/api/v1/systeminfo", path == "/api/v1/me",
		strings.HasPrefix(path, "/api/v1/auth/"):
		return false
	}
	return true
}
