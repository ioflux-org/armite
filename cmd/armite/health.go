package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ioflux-org/armite/internal/app"
	"github.com/ioflux-org/armite/internal/config"
	"github.com/ioflux-org/armite/internal/pki"
)

// selfClient is an HTTP client for the server on this machine. It trusts
// the CA in home, checks the certificate under the ARM hostname and
// dials the listener's own address whatever the URL says, so it works
// before any hostname resolves. The error is the CA not being there.
func selfClient(cfg config.Config, home string) (*http.Client, error) {
	pem, err := os.ReadFile(filepath.Join(home, pki.CACertFile))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	addr := loopback(cfg.ListenerAddr)
	return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: cfg.ARMHost},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}, nil
}

// checkHealth asks the server once. It returns the answer as the server
// sent it, or the reason there is none.
func checkHealth(cfg config.Config, home string) (string, error) {
	client, err := selfClient(cfg, home)
	if err != nil {
		return "", fmt.Errorf("no CA yet: %w", err)
	}
	resp, err := client.Get(cfg.ARMBaseURL() + config.HealthPath)
	if err != nil {
		// A server that runs from another home has another CA: say so,
		// instead of the TLS library's "unknown authority".
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &unknown) {
			return "", fmt.Errorf("the server on %s has a certificate the CA in %s "+
				"did not issue: it runs from another home directory (ARMITE_HOME), "+
				"or is not Armite", loopback(cfg.ListenerAddr), home)
		}
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	// The certificate was the CA's, so this is an Armite of this home. One
	// that answers anything else was built before the endpoint existed.
	var h app.Health
	err = json.Unmarshal(body, &h)
	if err != nil || resp.StatusCode != http.StatusOK || h.Status != "ok" {
		return "", fmt.Errorf("%s answered %d to %s: that Armite has no health endpoint",
			loopback(cfg.ListenerAddr), resp.StatusCode, config.HealthPath)
	}
	return strings.TrimSpace(string(body)), nil
}

// waitHealthy asks until the server answers or wait has passed; with no
// wait it asks once. The error is the last reason.
func waitHealthy(cfg config.Config, home string, wait time.Duration) (string, error) {
	deadline := time.Now().Add(wait)
	for {
		body, err := checkHealth(cfg, home)
		if err == nil || !time.Now().Before(deadline) {
			return body, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// healthWait reads the arguments of "armite health": nothing, or --wait
// and a duration, written "--wait 30s" or "--wait=30s". A number with
// no unit is seconds: "--wait 30".
func healthWait(args []string) (time.Duration, error) {
	var value string
	switch {
	case len(args) == 0:
		return 0, nil
	case len(args) == 2 && args[0] == "--wait":
		value = args[1]
	case len(args) == 1 && strings.HasPrefix(args[0], "--wait="):
		value = strings.TrimPrefix(args[0], "--wait=")
	default:
		return 0, fmt.Errorf("usage: armite health [--wait <duration>]")
	}
	// ParseDuration refuses a number with no unit. sleep and timeout read
	// one as seconds, and so does this: digits and dots only get an "s".
	unit := ""
	if strings.Trim(value, "0123456789.") == "" {
		unit = "s"
	}
	d, err := time.ParseDuration(value + unit)
	if err != nil || d < 0 {
		return 0, fmt.Errorf(
			"--wait takes seconds or a duration like 1m30s, not %q", value)
	}
	return d, nil
}

// runHealth is "armite health": exit 0 and the server's answer on stdout
// when it is up, exit 1 and the reason on stderr when it is not. With
// --wait it keeps asking for that long, which is how a script waits for
// a server it has just started.
func runHealth(cfg config.Config, args []string) {
	wait, err := healthWait(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	body, err := waitHealthy(cfg, config.Home(), wait)
	if err != nil {
		fmt.Fprintf(os.Stderr, "not healthy: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(body)
}
