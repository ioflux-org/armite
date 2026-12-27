package router

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ioflux-org/armite/internal/config"
)

// plane returns a handler that identifies itself, so dispatch can be
// asserted with no real plane behind it.
func plane(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Plane", name)
		w.WriteHeader(http.StatusOK)
	})
}

func TestPlaneDispatch(t *testing.T) {
	rt := New(config.Default(), plane("login"), plane("arm"), plane("vault"), plane("blob"), plane("graph"))

	tests := []struct {
		name string
		host string
		want string
	}{
		{"arm host with port", "management.localhost:8443", "arm"},
		{"arm host without port", "management.localhost", "arm"},
		{"unknown host defaults to arm", "127.0.0.1:8443", "arm"},
		{"login host is a different plane", "login.localhost:8443", "login"},
		{"login host without port", "login.localhost", "login"},
		{"vault host with port", "kv-demo.vault.localhost:8443", "vault"},
		{"vault host without port", "kv-demo.vault.localhost", "vault"},
		{"bare vault suffix is not a vault", "vault.localhost:8443", "arm"},
		{"blob host with port", "mystore.blob.core.localhost:8443", "blob"},
		{"queue host goes to the blob plane too", "mystore.queue.core.localhost", "blob"},
		{"bare blob suffix is not an account", "blob.core.localhost", "arm"},
		{"graph host with port", "graph.localhost:8443", "graph"},
		{"graph host without port", "graph.localhost", "graph"},
	}

	for _, tc := range tests {
		req := httptest.NewRequest(http.MethodGet, "https://"+tc.host+"/", nil)
		res := httptest.NewRecorder()
		rt.ServeHTTP(res, req)
		if got := res.Header().Get("X-Plane"); got != tc.want {
			t.Errorf("%s: dispatched to %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestStorageOffFallsThroughToARM(t *testing.T) {
	rt := New(config.Default(), plane("login"), plane("arm"), plane("vault"), nil, plane("graph"))
	req := httptest.NewRequest(http.MethodGet, "https://mystore.blob.core.localhost:8443/", nil)
	res := httptest.NewRecorder()
	rt.ServeHTTP(res, req)
	if got := res.Header().Get("X-Plane"); got != "arm" {
		t.Errorf("with no blob plane, dispatched to %q, want arm", got)
	}
}

// The health path is answered before the hostname is looked at: on a
// plane's own name, on a storage account's, on a bare address. Any other
// path still reaches its plane, and without WithHealth the path is one
// more request for the planes.
func TestHealthIsAnsweredOnEveryHost(t *testing.T) {
	planes := func() *Router {
		return New(config.Default(), plane("login"), plane("arm"), plane("vault"),
			plane("blob"), plane("graph"))
	}
	served := func(rt *Router, host, path string) string {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+path, nil)
		res := httptest.NewRecorder()
		rt.ServeHTTP(res, req)
		return res.Header().Get("X-Plane")
	}
	rt := planes().WithHealth(plane("health"))
	for _, host := range []string{
		"management.localhost:8443", "login.localhost:8443", "graph.localhost:8443",
		"kv-demo.vault.localhost:8443", "mystore.blob.core.localhost:8443",
		"127.0.0.1:8443", "10.1.2.3:8443",
	} {
		if got := served(rt, host, config.HealthPath); got != "health" {
			t.Errorf("%s%s: answered by %q, want health", host, config.HealthPath, got)
		}
	}
	// Only the exact path is the server's own: these still reach a plane.
	const account = "mystore.blob.core.localhost:8443"
	for _, path := range []string{config.HealthPath + "/", config.HealthPath + "z",
		"/_armite", "/health", "/container/blob/health"} {
		if got := served(rt, account, path); got != "blob" {
			t.Errorf("%s: answered by %q, want blob", path, got)
		}
	}
	if got := served(planes(), "127.0.0.1:8443", config.HealthPath); got != "arm" {
		t.Errorf("without WithHealth: answered by %q, want arm", got)
	}
}
