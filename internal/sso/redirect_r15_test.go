package sso

import "testing"

// R15: open-redirect payloads in the SSO "next" parameter are dropped; only
// in-app hash routes survive (the redirect target is always "/" + next).
func TestR15SafeNextOpenRedirect(t *testing.T) {
	for _, bad := range []string{"//evil.example", "https://evil.example", "/\\evil.example", "https:evil.example",
		"javascript:alert(1)", "data:text/html,x", "#/x\\@evil", "#/x\r\nLocation: //evil", "#/ x", "\t#/x", "#/login?next=//evil",
		"#/sso/callback", "%23/x", "/#/x", "#/" + string(make([]byte, 600))} {
		if got := safeNext(bad); got != "" {
			t.Errorf("safeNext(%q) = %q", bad, got)
		}
	}
	for _, ok := range []string{"#/", "#/projects/team", "#//evil.example"} { // a fragment never leaves the origin
		if safeNext(ok) != ok {
			t.Errorf("safeNext(%q) dropped", ok)
		}
	}
}
