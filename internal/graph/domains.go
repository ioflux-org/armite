package graph

import (
	"net/http"
	"strings"

	"github.com/ioflux-org/armite/internal/gateway"
)

// tenantDomain is Graph's domain resource for the one domain the
// tenant has: the name from configuration (tenant_domain), with the
// flags Entra gives the domain a tenant is born with. A client picks
// a domain by those flags; Terraform's azuread_domains filters on them.
func (p *Plane) tenantDomain() map[string]any {
	return map[string]any{
		"id":                 p.cfg.TenantDomain,
		"authenticationType": "Managed",
		"isAdminManaged":     true,
		"isDefault":          true,
		"isInitial":          true,
		"isRoot":             true,
		"isVerified":         true,
		"supportedServices":  []string{"Email", "OfficeCommunicationsOnline"},
		// Graph's null for "not set".
		"availabilityStatus":               nil,
		"state":                            nil,
		"passwordValidityPeriodInDays":     nil,
		"passwordNotificationWindowInDays": nil,
	}
}

// serveDomains lists the domain. Query options are not read: Graph
// itself ignores $filter and $top on this collection, and clients
// filter what comes back.
func (p *Plane) serveDomains(w http.ResponseWriter, r *http.Request) {
	gateway.WriteJSON(w, http.StatusOK, map[string]any{
		"@odata.context": p.cfg.GraphBaseURL() + "/v1.0/$metadata#domains",
		"value":          []map[string]any{p.tenantDomain()},
	})
}

// serveDomain answers for one domain by name. Names are DNS names, so
// case does not matter.
func (p *Plane) serveDomain(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !strings.EqualFold(name, p.cfg.TenantDomain) {
		notFound(w, name)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, p.tenantDomain())
}

// refuseDomainChange answers every write. Without it the request falls
// through to the directory's collections and is told that "domains"
// does not exist, right after a GET listed one.
func (p *Plane) refuseDomainChange(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotImplemented, "NotImplemented",
		"The tenant's one domain is set in configuration (tenant_domain); domains "+
			"are not added, changed or removed through Graph. "+
			"See https://armite.cloud/divergences.")
}
