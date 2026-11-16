package api

import (
	"mime"
	"net/http"
	"net/url"
	"strings"

	"anchorage/internal/app"
	"anchorage/internal/auth"
)

// isJSON reports whether the request declares a JSON body.
func isJSON(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && (mt == "application/json" || strings.HasSuffix(mt, "+json"))
}

// hasBody reports whether a server-side request carries a body
// (ContentLength is -1 for chunked bodies of unknown length).
func hasBody(r *http.Request) bool { return r.ContentLength != 0 }

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// CSRFGuard protects the management API (/api/v1/...) against cross-site
// request forgery by browsers that hold the web UI session cookie
// (anchorage_session) or cached Basic credentials (the registry endpoints
// send Basic challenges, so a browser may remember them for the origin).
// For unsafe methods it
//   - rejects requests whose Sec-Fetch-Site is "cross-site";
//   - rejects requests whose Origin is present but differs from the request
//     host or the configured external URL;
//   - requires Content-Type: application/json when a body is sent (415),
//     since HTML forms cannot send that type without a CORS preflight;
//   - for requests that authenticate with the session cookie (no
//     Authorization header) on /api/ and /ui/, also requires the
//     X-Requested-With header (403): a custom header cannot be sent
//     cross-site without a CORS preflight, so even a body-less form POST
//     from an old browser without Origin / Sec-Fetch-Site is refused.
//
// The cookie itself is SameSite=Strict (defense in depth). Other paths
// (/v2, /repository) pass through untouched; their clients are CLI tools
// and the session cookie is not accepted there.
func CSRFGuard(externalURL string, next http.Handler) http.Handler {
	var extOrigin string
	if u, err := url.Parse(externalURL); err == nil && u.Scheme != "" && u.Host != "" {
		extOrigin = strings.ToLower(u.Scheme + "://" + u.Host)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if safeMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		cookie := auth.CookieAuth(r) && (strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ui/"))
		if !cookie && !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
			app.WriteError(w, http.StatusForbidden, "cross-site request rejected")
			return
		}
		if o := r.Header.Get("Origin"); o != "" && !sameOrigin(o, r, extOrigin) {
			app.WriteError(w, http.StatusForbidden, "cross-origin request rejected")
			return
		}
		if hasBody(r) && !isJSON(r) {
			app.WriteError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
		if cookie && r.Header.Get("X-Requested-With") == "" {
			app.WriteError(w, http.StatusForbidden, "X-Requested-With header is required with the session cookie")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func sameOrigin(origin string, r *http.Request, extOrigin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false // includes "null"
	}
	o := strings.ToLower(u.Scheme + "://" + u.Host)
	if extOrigin != "" && o == extOrigin {
		return true
	}
	return strings.EqualFold(u.Host, r.Host)
}
