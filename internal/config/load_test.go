package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// testStateKey is 32 zero bytes, base64.
const testStateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func writeYAML(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "armite.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDefaultsOnly(t *testing.T) {
	got, err := Load("")
	if err != nil || got.TenantID != Default().TenantID {
		t.Fatalf("Load(\"\") = %+v, %v", got.TenantID, err)
	}
}

func TestLoadOverlaysTheFile(t *testing.T) {
	path := writeYAML(t, `
tenant_id: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa
vault_host: kv.local
clients:
- id: 33333333-3333-3333-3333-333333333333
  secret: changed
  object_id: 44444444-4444-4444-4444-444444444444
managed_identity:
  client_id: 99999999-9999-9999-9999-999999999999
`)
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.TenantID != "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" || got.VaultHost != "kv.local" {
		t.Errorf("scalars not overlaid: %+v", got)
	}
	if got.SubscriptionID != Default().SubscriptionID || got.ARMHost != "management.localhost" {
		t.Errorf("absent keys must keep defaults: %+v", got)
	}
	if len(got.Clients) != 1 || got.Clients[0].Secret != "changed" {
		t.Errorf("a present list replaces the default list: %+v", got.Clients)
	}
	mi := got.ManagedIdentity
	if mi.ClientID != "99999999-9999-9999-9999-999999999999" ||
		mi.ObjectID != Default().ManagedIdentity.ObjectID {
		t.Errorf("nested struct must overlay field by field: %+v", mi)
	}
	if got.IssuerURL() != "https://login.localhost:8443/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/v2.0" {
		t.Errorf("derived values must follow: %s", got.IssuerURL())
	}
}

func TestLoadEnvAfterFile(t *testing.T) {
	path := writeYAML(t, "listener_addr: 127.0.0.1:9443\nstate:\n  dir: /tmp/a\n")
	t.Setenv("ARMITE_LISTEN_ADDR", "0.0.0.0:9443")
	t.Setenv("ARMITE_STATE_DIR", "/tmp/b")
	t.Setenv("ARMITE_STATE_KEY", testStateKey)
	t.Setenv("ARMITE_LOG_FORMAT", "json")
	got, err := Load(path)
	if err != nil || got.ListenerAddr != "0.0.0.0:9443" {
		t.Errorf("env must win over the file: %q, %v", got.ListenerAddr, err)
	}
	if got.State.Dir != "/tmp/b" || got.State.Key != testStateKey {
		t.Errorf("state env must win over the file: %+v", got.State)
	}
	if got.Log.Format != "json" {
		t.Errorf("log format env must apply: %q", got.Log.Format)
	}
}

func TestValidateNamesEveryProblem(t *testing.T) {
	bad := Default()
	bad.TenantID = "not-a-guid"
	bad.TenantDomain = "Armite"
	bad.VaultHost = "vault.localhost:8443"
	bad.LoginHost = bad.ARMHost
	bad.Clients[0].Secret = ""
	bad.RoleAssignments = append(bad.RoleAssignments, SeedAssignment{
		PrincipalID: "77777777-7777-7777-7777-777777777777", RoleDefinitionID: "x", Scope: "sub"})
	bad.State.CompactAfterMB = -1
	bad.State.Key = "not-a-key"
	bad.BlobHost = "storage.localhost"
	bad.Azurite = Azurite{Mode: "byo", Upstream: "azurite:10000",
		Accounts: []StorageAccount{{Name: "Bad-Name", Key: "not base64!"}}}
	err := bad.Validate()
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"tenant_id", "vault_host", "arm_host/login_host/vault_host",
		"clients[0].secret", "role_assignments[2].principal_id", "role_assignments[2].role_definition_id",
		"role_assignments[2].scope", "state.compact_after_mb", "state.key", "blob_host",
		"azurite.upstream", "azurite.accounts[0].name", "azurite.accounts[0].key", "tenant_domain"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error must mention %s:\n%v", want, err)
		}
	}
	if Default().Validate() != nil {
		t.Errorf("the defaults must validate: %v", Default().Validate())
	}
	good := Default()
	good.State = State{Dir: "", CompactAfterMB: 0, Key: testStateKey}
	good.Azurite = Azurite{Mode: "byo", Upstream: "http://azurite:10000",
		Accounts: []StorageAccount{{Name: "devstoreaccount1", Key: testStateKey}}}
	if err := good.Validate(); err != nil {
		t.Errorf("memory only, never compact, a real key, a byo azurite: %v", err)
	}
	good.Azurite = Azurite{Mode: "nope"}
	if err := good.Validate(); err == nil || !strings.Contains(err.Error(), "azurite.mode") {
		t.Errorf("an unknown azurite mode must be named: %v", err)
	}
	good.Azurite = Default().Azurite
	good.Log.Format = "xml"
	if err := good.Validate(); err == nil || !strings.Contains(err.Error(), "log.format") {
		t.Errorf("an unknown log format must be named: %v", err)
	}
	good = Default()
	for _, domain := range []string{"", "localhost", "ada@armite.local", "armite.local.",
		"-a.local", "a b.local", "Armite.Local"} {
		good.TenantDomain = domain
		if err := good.Validate(); err == nil || !strings.Contains(err.Error(), "tenant_domain") {
			t.Errorf("tenant_domain %q must be refused: %v", domain, err)
		}
	}
	good.TenantDomain = "contoso.onmicrosoft.com"
	if err := good.Validate(); err != nil {
		t.Errorf("a domain of three labels: %v", err)
	}
	same := Default()
	same.BlobHost = "blob.localhost"
	same.VaultHost = "blob.localhost"
	if err := same.Validate(); err == nil || !strings.Contains(err.Error(), "five different") {
		t.Errorf("two planes on one hostname must be refused: %v", err)
	}
}

func TestRedactedAndYAMLRoundTrip(t *testing.T) {
	out, err := Default().YAML()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Load(writeYAML(t, string(out)))
	if err != nil {
		t.Fatalf("YAML() must be loadable: %v", err)
	}
	if got.Clients[0].Secret != "armite-secret" {
		t.Error("round trip lost the secret")
	}
	withKey := Default()
	withKey.State.Key = testStateKey
	red, _ := withKey.Redacted().YAML()
	if strings.Contains(string(red), "armite-secret") ||
		strings.Contains(string(red), testStateKey) || strings.Count(string(red), "***") != 2 {
		t.Errorf("Redacted must mask the client secret and the state key:\n%s", red)
	}
	if red, _ = Default().Redacted().YAML(); !strings.Contains(string(red), `key: ""`) {
		t.Errorf("an empty state key has nothing to mask:\n%s", red)
	}
}

// Changing a principal's object id without touching role_assignments
// leaves the default seeds pointing at a principal that no longer
// exists; Load must say so rather than seed a dangling assignment.
func TestLoadRejectsSeedsForUnknownPrincipal(t *testing.T) {
	path := writeYAML(t, "managed_identity:\n  object_id: 99999999-9999-9999-9999-999999999999\n")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "role_assignments[1].principal_id") {
		t.Errorf("want the dangling seed named, got: %v", err)
	}
}

func TestTemplateIsCommentedAndLoadable(t *testing.T) {
	out, err := Template()
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	wants := []string{"# Armite configuration", "# Owner", "# Contributor", "role_assignments:",
		"# Where resources, role assignments and secrets persist", "compact_after_mb: 8",
		"tenant_domain: armite.local # the tenant's one domain",
		"token_lifetime: 1h # how long a token lasts",
		"blob_host: blob.core.localhost", "# The blob store behind storage accounts", "mode: managed",
		"# text: one line per message", "format: text"}
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("template lacks %q:\n%s", want, text)
		}
	}
	got, err := Load(writeYAML(t, text))
	if err != nil {
		t.Fatalf("the template must load unchanged: %v", err)
	}
	if got.TenantID != Default().TenantID || len(got.RoleAssignments) != 2 {
		t.Errorf("template round trip changed the defaults: %+v", got)
	}
}

func TestLoadRejectsUnknownKeys(t *testing.T) {
	path := writeYAML(t, "tenant_id: 11111111-1111-1111-1111-111111111111\nvault_hots: x\n")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "line 2: field vault_hots not found") ||
		!strings.Contains(err.Error(), "2 | vault_hots: x") || strings.Contains(err.Error(), "in type") {
		t.Errorf("unknown key must be named with its line and source, got: %v", err)
	}
}

func TestLoadRejectsBadYAMLAndMissingFile(t *testing.T) {
	_, err := Load(writeYAML(t, "tenant_id: x\nclients: [\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2:") {
		t.Errorf("malformed YAML must fail with its line, got: %v", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Error("a missing file named explicitly must fail")
	}
	if _, err := Load(writeYAML(t, "")); err != nil {
		t.Errorf("an empty file is defaults: %v", err)
	}
}

func TestAnnotateRejectsUnknownPath(t *testing.T) {
	var doc yaml.Node
	if err := doc.Encode(Default()); err != nil {
		t.Fatal(err)
	}
	if err := annotate(&doc, "clients.0.secret", "", "change me"); err != nil {
		t.Errorf("known path: %v", err)
	}
	for _, path := range []string{"no_such_key", "clients.7.secret", "clients.x"} {
		if err := annotate(&doc, path, "h", ""); err == nil {
			t.Errorf("annotate(%q) must fail: a renamed key must not drop its comment", path)
		}
	}
}

// A number with no unit is seconds. Everything else is Go's own form,
// and what Go refuses stays refused.
func TestParseDuration(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"1h", time.Hour, true},
		{"90s", 90 * time.Second, true},
		{"1h30m", 90 * time.Minute, true},
		{"300", 300 * time.Second, true},
		{"1.5", 1500 * time.Millisecond, true},
		{"0", 0, true},
		{"-5s", -5 * time.Second, true},
		{"", 0, false},
		{"soon", 0, false},
		{"1m30", 0, false},
		{"30n", 0, false},
		{"-5", 0, false},
		{"5 m", 0, false},
		{"1.2.3", 0, false},
	} {
		got, err := ParseDuration(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v, ok %v",
				tc.in, got, err, tc.want, tc.ok)
		}
	}
}

// token_lifetime is one hour unless the file or the environment says
// otherwise, and a value that cannot be a lifetime is refused by name.
func TestTokenLifetime(t *testing.T) {
	if got := Default().TokenTTL(); got != time.Hour {
		t.Errorf("the default is %v, want 1h", got)
	}
	for _, tc := range []struct {
		body string
		want time.Duration
	}{
		{"token_lifetime: 5m\n", 5 * time.Minute},
		{"token_lifetime: 300\n", 5 * time.Minute},
		{"token_lifetime: 1h30m\n", 90 * time.Minute},
		{"token_lifetime: 2.9\n", 2 * time.Second},
		{"token_lifetime:\n", time.Hour},
		{"tenant_name: Contoso\n", time.Hour},
	} {
		got, err := Load(writeYAML(t, tc.body))
		if err != nil || got.TokenTTL() != tc.want {
			t.Errorf("%q: TokenTTL = %v, %v; want %v",
				tc.body, got.TokenTTL(), err, tc.want)
		}
	}

	cfg := Default()
	for _, tc := range []struct{ value, want string }{
		{"soon", "not a duration"},
		{"", "not a duration"},
		{"1m30", "not a duration"},
		{"1d", "not a duration"},
		{"1s", "too short"},
		{"1.9", "too short"},
		{"0", "too short"},
		{"-5m", "too short"},
	} {
		cfg.TokenLifetime = tc.value
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "token_lifetime: ") ||
			!strings.Contains(err.Error(), tc.want) {
			t.Errorf("token_lifetime %q: want %q in the error, got: %v",
				tc.value, tc.want, err)
		}
	}
	for _, value := range []string{"2s", "2", "1m", "24h", "8760h"} {
		cfg.TokenLifetime = value
		if err := cfg.Validate(); err != nil {
			t.Errorf("token_lifetime %q must be accepted: %v", value, err)
		}
	}

	t.Setenv("ARMITE_TOKEN_LIFETIME", "45")
	got, err := Load(writeYAML(t, "token_lifetime: 5m\n"))
	if err != nil || got.TokenTTL() != 45*time.Second {
		t.Errorf("env must win over the file: %v, %v", got.TokenTTL(), err)
	}
	t.Setenv("ARMITE_TOKEN_LIFETIME", "soon")
	_, err = Load("")
	if err == nil || !strings.Contains(err.Error(), `token_lifetime: "soon"`) {
		t.Errorf("a bad value from the environment must be named: %v", err)
	}
}
