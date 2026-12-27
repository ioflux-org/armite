package main

import (
	"context"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ioflux-org/armite/internal/app"
	"github.com/ioflux-org/armite/internal/app/apptest"
	"github.com/ioflux-org/armite/internal/config"
	"github.com/ioflux-org/armite/internal/pki"
)

// testConfig is the default configuration on ports the system picks,
// with the state in memory and no storage. The ARM hostname resolves
// nowhere (.invalid never does), so these tests pass only while the
// client dials the listener's address and not the name in the URL.
func testConfig() config.Config {
	cfg := config.Default()
	cfg.ARMHost = "management.armite.invalid"
	cfg.ListenerAddr, cfg.IMDSAddr = "127.0.0.1:0", "127.0.0.1:0"
	cfg.State.Dir, cfg.Azurite.Mode = "", "off"
	return cfg
}

func TestHealthOfARunningServer(t *testing.T) {
	home := t.TempDir()
	s := apptest.StartWith(t, testConfig(), home)
	cfg := s.App.Config

	body, err := checkHealth(cfg, home)
	if err != nil {
		t.Fatalf("a running server: %v", err)
	}
	if want := `{"status":"ok","version":"test","storage":"off"}`; body != want {
		t.Errorf("answer = %s, want %s", body, want)
	}
	// The doctor knows the same server through the same client.
	if f, running := listenerFinding(cfg, home); f.status != "ok" || !running {
		t.Errorf("listenerFinding = %+v, running %v", f, running)
	}

	s.Stop()
	if _, err := checkHealth(cfg, home); err == nil {
		t.Error("a stopped server was reported healthy")
	}
	start := time.Now()
	if _, err := waitHealthy(cfg, home, 500*time.Millisecond); err == nil {
		t.Error("waiting on a stopped server succeeded")
	}
	if waited := time.Since(start); waited < 500*time.Millisecond {
		t.Errorf("gave up after %v, before the wait was over", waited)
	}
	if f, running := listenerFinding(cfg, home); f.detail != "free" || running {
		t.Errorf("after the stop, listenerFinding = %+v, running %v", f, running)
	}
}

// A script starts the server and asks at once. The first questions land
// before anything serves; waitHealthy has its answer when the server
// does.
func TestWaitHealthySeesTheServerComeUp(t *testing.T) {
	home := t.TempDir()
	_, err := checkHealth(testConfig(), home)
	if err == nil || !strings.Contains(err.Error(), "no CA yet") {
		t.Fatalf("an empty home: %v, want the missing CA", err)
	}
	// New binds the port and writes the CA; nothing answers until Serve.
	a, err := app.New(testConfig(), home, "test")
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		body string
		err  error
	}
	asked := make(chan answer, 1)
	go func() {
		body, err := waitHealthy(a.Config, home, 30*time.Second)
		asked <- answer{body, err}
	}()
	time.Sleep(300 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- a.Serve(ctx) }()
	got := <-asked
	cancel()
	if err := <-served; err != nil {
		t.Errorf("serve: %v", err)
	}
	if got.err != nil || !strings.Contains(got.body, `"status":"ok"`) {
		t.Errorf("waitHealthy = %q, %v", got.body, got.err)
	}
}

// Whatever holds the port must say it is a healthy Armite: a server
// that knows no health path, one that is not ok or not answering 200,
// one that does not speak JSON, an Armite of another home and something
// that does not speak TLS are all refused.
func TestHealthRefusesAStranger(t *testing.T) {
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			w.Write([]byte(body))
		}
	}
	for name, h := range map[string]http.HandlerFunc{
		"no health path": answer(401, `{"error":{"code":"AuthenticationFailed"}}`),
		"not ok":         answer(200, `{"status":"starting"}`),
		"ok in a 503":    answer(503, `{"status":"ok"}`),
		"not JSON":       answer(200, `ok`),
	} {
		srv := httptest.NewTLSServer(h)
		// The test server's certificate plays the CA, and names example.com.
		home := t.TempDir()
		block := &pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}
		ca := filepath.Join(home, pki.CACertFile)
		if err := os.WriteFile(ca, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := testConfig()
		cfg.ARMHost, cfg.ListenerAddr = "example.com", srv.Listener.Addr().String()
		if body, err := checkHealth(cfg, home); err == nil {
			t.Errorf("%s: reported healthy: %s", name, body)
		} else if !strings.Contains(err.Error(), "no health endpoint") {
			t.Errorf("%s: %v, want it to say there is no health endpoint", name, err)
		}
		srv.Close()
	}

	// An Armite that runs from another home: its CA is not ours, and the
	// error says so.
	other := apptest.StartWith(t, testConfig(), t.TempDir())
	home := t.TempDir()
	apptest.StartWith(t, testConfig(), home).Stop() // leaves a CA in home
	if _, err := checkHealth(other.App.Config, home); err == nil ||
		!strings.Contains(err.Error(), "another home directory") {
		t.Errorf("a server of another home: %v, want it to name the home directory", err)
	}

	// Something that accepts the connection and hangs up: no TLS at all.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	cfg := testConfig()
	cfg.ListenerAddr = ln.Addr().String()
	if body, err := checkHealth(cfg, home); err == nil {
		t.Errorf("a plain TCP listener was reported healthy: %s", body)
	}
	if f, running := listenerFinding(cfg, home); f.status != "fail" || running {
		t.Errorf("listenerFinding on a stranger = %+v, running %v", f, running)
	}
}

func TestHealthWaitArguments(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want time.Duration
		ok   bool
	}{
		{nil, 0, true},
		{[]string{"--wait", "30s"}, 30 * time.Second, true},
		{[]string{"--wait", "1m30s"}, 90 * time.Second, true},
		{[]string{"--wait=30s"}, 30 * time.Second, true},
		{[]string{"--wait", "30"}, 30 * time.Second, true},
		{[]string{"--wait=45"}, 45 * time.Second, true},
		{[]string{"--wait", "1.5"}, 1500 * time.Millisecond, true},
		{[]string{"--wait="}, 0, false},
		{[]string{"--wait=30s", "more"}, 0, false},
		{[]string{"--wait"}, 0, false},
		{[]string{"--wait", "soon"}, 0, false},
		{[]string{"--wait", "1m30"}, 0, false},
		{[]string{"--wait", "30n"}, 0, false},
		{[]string{"--wait", "-5"}, 0, false},
		{[]string{"--wait", "-5s"}, 0, false},
		{[]string{"--timeout", "30s"}, 0, false},
		{[]string{"--help"}, 0, false},
		{[]string{"30s"}, 0, false},
	} {
		got, err := healthWait(tc.args)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("healthWait(%q) = %v, %v; want %v, ok %v",
				tc.args, got, err, tc.want, tc.ok)
		}
	}
}
