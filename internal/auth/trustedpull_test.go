package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

// A trusted-pull principal may read and pull any project — private ones
// included — but never push, delete or manage.
func TestTrustedPullCan(t *testing.T) {
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	s := New(st)

	priv := &store.Project{Name: "priv"} // not public, not internal
	if err := st.CreateProject(ctx, priv); err != nil {
		t.Fatal(err)
	}

	trusted := &Principal{Kind: KindAnonymous, Name: "anonymous", TrustedPull: true}
	for _, a := range []Action{ActionRead, ActionPull} {
		if !s.Can(ctx, trusted, priv, a) {
			t.Fatalf("trusted-pull denied %s on a private project", a)
		}
	}
	for _, a := range []Action{ActionPush, ActionDelete, ActionScan, ActionManage} {
		if s.Can(ctx, trusted, priv, a) {
			t.Fatalf("trusted-pull wrongly allowed %s", a)
		}
	}
	// A plain anonymous caller still cannot read a private project.
	if s.Can(ctx, Anonymous, priv, ActionPull) {
		t.Fatal("plain anonymous pulled a private project")
	}
}

func TestInTrustedPull(t *testing.T) {
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s := New(st)
	s.TrustedPullNetworks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	mk := func(remote string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/v2/priv/manifests/latest", nil)
		r.RemoteAddr = remote
		return r
	}
	if !s.inTrustedPull(mk("10.1.2.3:4567")) {
		t.Fatal("10.1.2.3 should be in the trusted-pull network")
	}
	if s.inTrustedPull(mk("8.8.8.8:4567")) {
		t.Fatal("8.8.8.8 should not be in the trusted-pull network")
	}
	// No networks configured: always false.
	s.TrustedPullNetworks = nil
	if s.inTrustedPull(mk("10.1.2.3:4567")) {
		t.Fatal("no trusted-pull networks: must be false")
	}
}
