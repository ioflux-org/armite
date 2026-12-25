package graph

import "testing"

// The request Terraform's azuread_domains sends, and what it reads: the
// name and the flags it filters on. The filtered request gets the same
// answer: Graph ignores $filter on domains, and so does Armite.
func TestTheTenantsDomainIsListed(t *testing.T) {
	p, cfg, tok := newPlane(t)
	targets := []string{"/v1.0/domains", "/beta/domains",
		"/v1.0/domains?$filter=isDefault%20eq%20false"}
	flags := []string{"isInitial", "isDefault", "isRoot", "isVerified", "isAdminManaged"}
	unset := []string{"availabilityStatus", "state", "passwordValidityPeriodInDays"}
	for _, target := range targets {
		code, out := call(t, p, "GET", target, tok, "")
		list, _ := out["value"].([]any)
		if code != 200 || len(list) != 1 {
			t.Fatalf("GET %s: %d %v, want one domain", target, code, out)
		}
		d := list[0].(map[string]any)
		if d["id"] != cfg.TenantDomain || d["authenticationType"] != "Managed" {
			t.Errorf("GET %s: domain = %v", target, d)
		}
		for _, flag := range flags {
			if d[flag] != true {
				t.Errorf("GET %s: %s = %v, want true", target, flag, d[flag])
			}
		}
		services, _ := d["supportedServices"].([]any)
		if len(services) != 2 || services[0] != "Email" {
			t.Errorf("GET %s: supportedServices = %v", target, services)
		}
		for _, name := range unset {
			if v, present := d[name]; !present || v != nil {
				t.Errorf("GET %s: %s = %v, want a null", target, name, v)
			}
		}
	}
	if code, _ := call(t, p, "GET", "/v1.0/domains", "", ""); code != 401 {
		t.Errorf("without a token: %d, want 401", code)
	}
}

func TestOneDomainByNameAndNoChanges(t *testing.T) {
	p, cfg, tok := newPlane(t)
	// errorCode reads error.code; a body without one compares as nil.
	errorCode := func(out map[string]any) any {
		body, _ := out["error"].(map[string]any)
		return body["code"]
	}
	code, out := call(t, p, "GET", "/v1.0/domains/ARMITE.local", tok, "")
	if code != 200 || out["id"] != cfg.TenantDomain || out["isInitial"] != true {
		t.Errorf("by name, in another case: %d %v", code, out)
	}
	code, out = call(t, p, "GET", "/v1.0/domains/contoso.com", tok, "")
	if code != 404 || errorCode(out) != "Request_ResourceNotFound" {
		t.Errorf("a domain the tenant does not have: %d %v", code, out)
	}
	for _, change := range []struct{ method, target, body string }{
		{"POST", "/v1.0/domains", `{"id":"contoso.com"}`},
		{"PATCH", "/v1.0/domains/armite.local", `{"isDefault":false}`},
		{"DELETE", "/v1.0/domains/armite.local", ""},
	} {
		code, out := call(t, p, change.method, change.target, tok, change.body)
		if code != 501 || errorCode(out) != "NotImplemented" {
			t.Errorf("%s %s: %d %v, want 501", change.method, change.target, code, out)
		}
	}
}
