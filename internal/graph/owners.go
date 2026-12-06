package graph

import (
	"errors"
	"net/http"

	"github.com/ioflux-org/armite/internal/directory"
	"github.com/ioflux-org/armite/internal/gateway"
)

// owned resolves {collection}/{key} to an object that can have owners -
// an application, a service principal or a group - or answers itself.
func (p *Plane) owned(w http.ResponseWriter, r *http.Request) (directory.Object, bool) {
	o, ok := p.target(w, r)
	if ok && o.Kind == directory.KindUser {
		writeError(w, http.StatusBadRequest, "BadRequest", "Resource not found for the segment 'owners'.")
		return directory.Object{}, false
	}
	return o, ok
}

// serveOwners lists who owns an object.
func (p *Plane) serveOwners(w http.ResponseWriter, r *http.Request) {
	o, ok := p.owned(w, r)
	if !ok {
		return
	}
	owners, _ := p.dir.Owners(o.ID)
	out := make([]map[string]any, 0, len(owners))
	for _, owner := range owners {
		out = append(out, typed(owner))
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{
		"@odata.context": p.cfg.GraphBaseURL() + "/v1.0/$metadata#directoryObjects",
		"value":          out,
	})
}

// serveAddOwner is POST owners/$ref.
func (p *Plane) serveAddOwner(w http.ResponseWriter, r *http.Request) {
	o, ok := p.owned(w, r)
	if !ok {
		return
	}
	id, ok := refID(w, r)
	if !ok {
		return
	}
	err := p.dir.AddOwner(o.ID, id)
	switch {
	case errors.Is(err, directory.ErrNotFound): // the object exists: it is the owner that does not
		notFound(w, id)
	case errors.Is(err, directory.ErrConflict):
		writeError(w, http.StatusBadRequest, "Request_BadRequest",
			"One or more added object references already exist for the following modified properties: 'owners'.")
	case err != nil:
		internalError(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// serveRemoveOwner is DELETE owners/{id}/$ref.
func (p *Plane) serveRemoveOwner(w http.ResponseWriter, r *http.Request) {
	o, ok := p.owned(w, r)
	if !ok {
		return
	}
	err := p.dir.RemoveOwner(o.ID, r.PathValue("owner"))
	switch {
	case errors.Is(err, directory.ErrNotFound):
		notFound(w, r.PathValue("owner"))
	case err != nil:
		internalError(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
