package authorization

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ioflux-org/armite/internal/azerr"
	"github.com/ioflux-org/armite/internal/gateway"
	"github.com/ioflux-org/armite/internal/rbac"
)

// maxBodyBytes bounds a PUT body: three properties, never more.
const maxBodyBytes = 1 << 20

// assignmentRequest is the PUT body az and the SDKs send.
type assignmentRequest struct {
	Properties struct {
		RoleDefinitionID string `json:"roleDefinitionId"`
		PrincipalID      string `json:"principalId"`
		PrincipalType    string `json:"principalType"`
		Description      string `json:"description"`
		Condition        string `json:"condition"`
	} `json:"properties"`
}

// assignment is the Role Assignments API resource (api-version 2022-04-01).
type assignment struct {
	ID         string               `json:"id"`
	Name       string               `json:"name"`
	Type       string               `json:"type"`
	Properties assignmentProperties `json:"properties"`
}

type assignmentProperties struct {
	RoleDefinitionID string    `json:"roleDefinitionId"`
	PrincipalID      string    `json:"principalId"`
	PrincipalType    string    `json:"principalType"`
	Scope            string    `json:"scope"`
	CreatedOn        time.Time `json:"createdOn"`
	UpdatedOn        time.Time `json:"updatedOn"`
	// Pointers, so that "not set" is null on the wire, as ARM sends it.
	Description      *string `json:"description"`
	Condition        *string `json:"condition"`
	ConditionVersion *string `json:"conditionVersion"`
}

// toAssignment maps a stored assignment to the wire. Only the
// description of an assignment can change, and that is not stamped, so
// updatedOn is createdOn; both are emitted in UTC, as real ARM does,
// whatever clock stamped them.
func toAssignment(a rbac.RoleAssignment) assignment {
	out := assignment{
		ID:   a.ID,
		Name: a.Name,
		Type: "Microsoft.Authorization/roleAssignments",
		Properties: assignmentProperties{
			RoleDefinitionID: definitionID(a.Scope, a.RoleDefinitionID),
			PrincipalID:      a.PrincipalID,
			PrincipalType:    a.PrincipalType,
			Scope:            a.Scope,
			CreatedOn:        a.CreatedOn.UTC(),
			UpdatedOn:        a.CreatedOn.UTC(),
		},
	}
	if a.Description != "" {
		out.Properties.Description = &a.Description
	}
	return out
}

// serveAssignments handles the collection (GET with $filter) and one
// assignment (PUT, GET, DELETE).
func (p *Provider) serveAssignments(w http.ResponseWriter, r *http.Request, rt gateway.Route) {
	id := rt.ID
	if !id.IsInstance() {
		if r.Method != http.MethodGet {
			azerr.WriteError(w, http.StatusMethodNotAllowed, azerr.CodeMethodNotAllowed,
				"The method '"+r.Method+"' is not allowed on the role assignment collection.")
			return
		}
		p.listAssignments(w, r, id.Scope)
		return
	}
	name := id.Names[0]
	switch r.Method {
	case http.MethodPut:
		p.putAssignment(w, r, id.Scope, name)
	case http.MethodGet:
		a, err := p.store.Get(name)
		if err != nil || !sameScope(a.Scope, id.Scope) {
			p.assignmentLookupError(w, name, err)
			return
		}
		gateway.WriteJSON(w, http.StatusOK, toAssignment(a))
	case http.MethodDelete:
		p.deleteAssignment(w, id.Scope, name)
	default:
		azerr.WriteError(w, http.StatusMethodNotAllowed, azerr.CodeMethodNotAllowed,
			"The method '"+r.Method+"' is not allowed on a role assignment.")
	}
}

// putAssignment creates an assignment named by the client. Who, what
// and where never change: a second PUT with the same name, principal,
// role and scope is the same assignment (201 again, with its
// description replaced if that differs); with a different principal,
// role or scope it is refused. The same grant under another name is
// ARM's 409.
func (p *Provider) putAssignment(w http.ResponseWriter, r *http.Request, scope, name string) {
	var body assignmentRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err := dec.Decode(&body); err != nil {
		azerr.WriteError(w, http.StatusBadRequest, azerr.CodeInvalidRequestContent,
			"The request content was invalid and could not be deserialized: "+err.Error())
		return
	}
	props := body.Properties
	if props.RoleDefinitionID == "" || props.PrincipalID == "" {
		azerr.WriteError(w, http.StatusBadRequest, azerr.CodeInvalidRequestContent,
			"The request content was invalid: properties.roleDefinitionId and "+
				"properties.principalId are required.")
		return
	}
	// A condition narrows what an assignment grants. Armite does not
	// evaluate conditions, and an assignment that ignored its own would
	// grant more than Azure does: refuse it instead.
	if strings.TrimSpace(props.Condition) != "" {
		azerr.WriteError(w, http.StatusBadRequest, azerr.CodeRoleAssignmentConditionUnsupported,
			"Armite does not evaluate role assignment conditions, and without its condition this "+
				"assignment would grant more than it does in Azure. Remove the condition to create it.")
		return
	}
	guid := strings.ToLower(lastSegment(props.RoleDefinitionID))
	if _, ok := p.defs[guid]; !ok {
		azerr.WriteError(w, http.StatusBadRequest, azerr.CodeRoleDefinitionDoesNotExist,
			"The specified role definition with ID '"+props.RoleDefinitionID+"' does not exist.")
		return
	}
	// The directory says whether the principal exists and what it is.
	// A stated principalType must agree with it, as ARM insists; an
	// omitted one is filled in.
	principal, ok := p.dir.PrincipalByID(props.PrincipalID)
	if !ok {
		azerr.WriteError(w, http.StatusBadRequest, azerr.CodePrincipalNotFound,
			"Principal "+props.PrincipalID+" does not exist in the directory "+p.cfg.TenantID+".")
		return
	}
	principalType := principalTypeOf(principal)
	if props.PrincipalType != "" && !strings.EqualFold(props.PrincipalType, principalType) {
		azerr.WriteError(w, http.StatusBadRequest, azerr.CodeUnmatchedPrincipalType,
			"The PrincipalId '"+props.PrincipalID+"' has type '"+principalType+
				"' , which is different from specified PrincipalType '"+props.PrincipalType+"'.")
		return
	}

	a := rbac.RoleAssignment{
		Name:             name,
		PrincipalID:      props.PrincipalID,
		PrincipalType:    principalType,
		RoleDefinitionID: guid,
		Scope:            scope,
		CreatedOn:        p.now().UTC(),
		Description:      props.Description,
	}
	err := p.store.Add(a)
	switch {
	case err == nil:
		// Created. Read it back: Add canonicalized it and set its ID.
	case errors.Is(err, rbac.ErrAssignmentNameTaken):
		existing, gerr := p.store.Get(name)
		if gerr != nil {
			internalError(w, gerr)
			return
		}
		same := strings.EqualFold(existing.PrincipalID, a.PrincipalID) &&
			existing.RoleDefinitionID == guid && sameScope(existing.Scope, scope)
		if !same {
			azerr.WriteError(w, http.StatusBadRequest, azerr.CodeRoleAssignmentUpdateNotPermitted,
				"Role assignment '"+name+"' already exists with different properties; "+
					"role assignments cannot be updated.")
			return
		}
		// Who, what and where are fixed; the description is not.
		if existing.Description != props.Description {
			if derr := p.store.Describe(name, props.Description); derr != nil {
				internalError(w, derr)
				return
			}
		}
	case errors.Is(err, rbac.ErrAssignmentExists):
		azerr.WriteError(w, http.StatusConflict, azerr.CodeRoleAssignmentExists,
			"The role assignment already exists.")
		return
	default:
		internalError(w, err)
		return
	}
	stored, err := p.store.Get(name)
	if err != nil {
		internalError(w, err)
		return
	}
	gateway.WriteJSON(w, http.StatusCreated, toAssignment(stored))
}

// deleteAssignment answers 200 with the revoked assignment, or 204 when
// there was nothing to revoke: deletes are idempotent.
func (p *Provider) deleteAssignment(w http.ResponseWriter, scope, name string) {
	a, err := p.store.Get(name)
	if errors.Is(err, rbac.ErrAssignmentNotFound) || (err == nil && !sameScope(a.Scope, scope)) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	deleted, err := p.store.Delete(name)
	if err != nil {
		internalError(w, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, toAssignment(deleted))
}

// assignmentLookupError maps a failed GET: not found (or found under
// another scope) is the client's 404, anything else is ours.
func (p *Provider) assignmentLookupError(w http.ResponseWriter, name string, err error) {
	if err == nil || errors.Is(err, rbac.ErrAssignmentNotFound) {
		azerr.WriteError(w, http.StatusNotFound, azerr.CodeRoleAssignmentNotFound,
			"The role assignment '"+name+"' was not found.")
		return
	}
	internalError(w, err)
}

// assignmentFilterRe accepts the terms az combines with "and":
// atScope(), principalId eq '…' (assignments to that principal itself)
// and assignedTo('…') (also those to the groups it is in).
var (
	andRe          = regexp.MustCompile(`(?i)\s+and\s+`)
	principalEqRe  = regexp.MustCompile(`(?i)^principalId\s+eq\s+'([^']*)'$`)
	assignedToRe   = regexp.MustCompile(`(?i)^assignedTo\('([^']*)'\)$`)
	atScopeLiteral = "atscope()"
)

// assignmentFilter is a parsed $filter: whether descendants of the scope
// are excluded, which principal to keep ("" for all), and whether the
// principal's groups count as the principal.
type assignmentFilter struct {
	atScope    bool
	principal  string
	withGroups bool
}

// parseAssignmentFilter reads the filter; ok is false for one Armite
// does not understand.
func parseAssignmentFilter(filter string) (f assignmentFilter, ok bool) {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return f, true
	}
	for _, term := range andRe.Split(filter, -1) {
		switch {
		case strings.ToLower(term) == atScopeLiteral:
			f.atScope = true
		case principalEqRe.MatchString(term):
			f.principal = principalEqRe.FindStringSubmatch(term)[1]
		case assignedToRe.MatchString(term):
			f.principal, f.withGroups = assignedToRe.FindStringSubmatch(term)[1], true
		default:
			return assignmentFilter{}, false
		}
	}
	return f, true
}

// listAssignments is ARM's ListForScope: everything at, above and below
// the scope, narrowed by $filter.
func (p *Provider) listAssignments(w http.ResponseWriter, r *http.Request, scope string) {
	filter := r.URL.Query().Get("$filter")
	f, ok := parseAssignmentFilter(filter)
	if !ok {
		azerr.WriteError(w, http.StatusBadRequest, azerr.CodeInvalidFilter,
			"The filter '"+filter+"' is not supported. Use atScope(), principalId eq '…' "+
				"or assignedTo('…').")
		return
	}
	all, err := p.store.List(scope, f.atScope)
	if err != nil {
		internalError(w, err)
		return
	}
	// Whose assignments to keep: the principal's and, for assignedTo,
	// those of every group it is in.
	keep := map[string]bool{strings.ToLower(f.principal): true}
	if f.withGroups {
		for _, id := range p.dir.TransitiveGroupIDs(f.principal) {
			keep[strings.ToLower(id)] = true
		}
	}
	out := make([]assignment, 0, len(all))
	for _, a := range all {
		if f.principal != "" && !keep[strings.ToLower(a.PrincipalID)] {
			continue
		}
		out = append(out, toAssignment(a))
	}
	gateway.WriteJSON(w, http.StatusOK, struct {
		Value []assignment `json:"value"`
	}{out})
}
