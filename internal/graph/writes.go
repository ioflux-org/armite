package graph

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/ioflux-org/armite/internal/directory"
	"github.com/ioflux-org/armite/internal/gateway"
)

// decode reads a JSON body into v. A missing body is an empty object,
// as Graph treats it; anything unreadable is answered here with 400.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v)
	if err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "Request_BadRequest",
			"Unable to read JSON request payload: "+err.Error())
		return false
	}
	return true
}

// readBody reads a JSON object twice over: into v, for the properties
// the handler acts on, and as its raw members, so everything else can
// be kept exactly as it came. A missing body is an empty object.
func readBody(w http.ResponseWriter, r *http.Request, v any) (map[string]json.RawMessage, bool) {
	raw := make(map[string]json.RawMessage)
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err == nil && len(bytes.TrimSpace(data)) > 0 {
		if err = json.Unmarshal(data, &raw); err == nil {
			err = json.Unmarshal(data, v)
		}
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "Request_BadRequest",
			"Unable to read JSON request payload: "+err.Error())
		return nil, false
	}
	// Certificates are not served. Dropping them quietly would leave a
	// client waiting for a credential that never appears.
	if certs := bytes.TrimSpace(raw["keyCredentials"]); len(certs) > 0 && string(certs) != "[]" && string(certs) != "null" {
		writeError(w, http.StatusNotImplemented, "NotImplemented",
			"Certificate credentials (keyCredentials) are not supported; see https://armite.cloud/divergences.")
		return nil, false
	}
	return raw, true
}

// interpreted reports whether Armite acts on a property of this kind
// of object itself: sets it, computes it, or stores it in a field of
// its own. Every other property is kept as it came (see extras).
func interpreted(kind, name string) bool {
	switch name {
	case "id", "createdDateTime", "displayName", "passwordCredentials", "keyCredentials":
		return true
	case "appId", "servicePrincipalNames", "servicePrincipalType", "appDisplayName":
		return kind == directory.KindApplication || kind == directory.KindServicePrincipal
	case "accountEnabled":
		return kind == directory.KindServicePrincipal || kind == directory.KindUser
	case "userPrincipalName", "passwordProfile":
		return kind == directory.KindUser
	case "mailNickname":
		return kind == directory.KindUser || kind == directory.KindGroup
	case "description", "mailEnabled", "securityEnabled":
		return kind == directory.KindGroup
	}
	return false
}

// extras picks the properties of a request body that Armite keeps
// without acting on them, so that they read back unchanged: an
// application's web and api blocks, a user's job title. OData
// annotations (@odata.type, owners@odata.bind) are instructions, not
// properties, and are never kept.
func extras(kind string, raw map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage)
	for name, value := range raw {
		if !strings.Contains(name, "@") && !interpreted(kind, name) {
			out[name] = value
		}
	}
	return out
}

// lastSegments reduces references such as
// "https://graph…/v1.0/directoryObjects/{id}" to their ids.
func lastSegments(refs []string) []string {
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		ref = strings.TrimRight(ref, "/")
		ids = append(ids, ref[strings.LastIndexByte(ref, '/')+1:])
	}
	return ids
}

// target resolves {collection}/{key} to a directory object, or answers
// 404 itself.
func (p *Plane) target(w http.ResponseWriter, r *http.Request) (directory.Object, bool) {
	kind, ok := collections[r.PathValue("collection")]
	if !ok {
		notFound(w, r.PathValue("collection"))
		return directory.Object{}, false
	}
	o, ok := p.lookup(kind, r.PathValue("key"))
	if !ok {
		notFound(w, r.PathValue("key"))
		return directory.Object{}, false
	}
	return o, true
}

// prop is one required property of a create request and whether the
// body carried it.
type prop struct {
	name    string
	present bool
}

// require answers 400 for the first absent property, in Graph's words.
func require(w http.ResponseWriter, resource string, props ...prop) bool {
	for _, p := range props {
		if !p.present {
			writeError(w, http.StatusBadRequest, "Request_BadRequest",
				"A value is required for property '"+p.name+"' of resource '"+resource+"'.")
			return false
		}
	}
	return true
}

// serveCreate is POST on a collection. Each kind has the required
// properties Graph documents: an application its displayName (the
// appId is ours to assign), a service principal the appId of an
// existing application (which names it), a user its names and a
// password, a group its name and its two flags.
func (p *Plane) serveCreate(w http.ResponseWriter, r *http.Request) {
	segment := r.PathValue("collection")
	kind, ok := collections[segment]
	if !ok {
		notFound(w, segment)
		return
	}
	var body struct {
		DisplayName       string `json:"displayName"`
		AppID             string `json:"appId"`
		AccountEnabled    *bool  `json:"accountEnabled"`
		UserPrincipalName string `json:"userPrincipalName"`
		MailNickname      string `json:"mailNickname"`
		PasswordProfile   struct {
			Password string `json:"password"`
		} `json:"passwordProfile"`
		Description     string   `json:"description"`
		MailEnabled     *bool    `json:"mailEnabled"`
		SecurityEnabled *bool    `json:"securityEnabled"`
		Owners          []string `json:"owners@odata.bind"`
		Members         []string `json:"members@odata.bind"`
	}
	raw, ok := readBody(w, r, &body)
	if !ok {
		return
	}
	o := directory.Object{Kind: kind, DisplayName: body.DisplayName, AccountEnabled: true,
		Owners: lastSegments(body.Owners), Members: lastSegments(body.Members), Props: extras(kind, raw)}
	if body.AccountEnabled != nil {
		o.AccountEnabled = *body.AccountEnabled
	}
	create := p.dir.Create
	// What a duplicate key is answered with: Graph's own status and code differ by kind.
	status, code := http.StatusConflict, "Request_MultipleObjectsWithSameKeyValue"
	conflict := "Another object with the same value for property appId already exists."
	switch kind {
	case directory.KindApplication:
		if !require(w, "Application", prop{"displayName", body.DisplayName != ""}) {
			return
		}
	case directory.KindServicePrincipal:
		app, ok := p.dir.ByAppID(directory.KindApplication, body.AppID)
		if body.AppID == "" || !ok {
			writeError(w, http.StatusBadRequest, "Request_BadRequest",
				"The appId '"+body.AppID+"' of the service principal does not reference a valid application object.")
			return
		}
		o.AppID, o.DisplayName = app.AppID, app.DisplayName
		conflict = "The service principal cannot be created, updated, or restored because the " +
			"service principal name " + app.AppID + " is already in use."
	case directory.KindUser:
		if !require(w, "User", prop{"accountEnabled", body.AccountEnabled != nil},
			prop{"displayName", body.DisplayName != ""}, prop{"mailNickname", body.MailNickname != ""},
			prop{"passwordProfile", body.PasswordProfile.Password != ""},
			prop{"userPrincipalName", body.UserPrincipalName != ""}) {
			return
		}
		if at := strings.IndexByte(body.UserPrincipalName, '@'); at < 1 || at == len(body.UserPrincipalName)-1 {
			writeError(w, http.StatusBadRequest, "Request_BadRequest",
				"The userPrincipalName '"+body.UserPrincipalName+"' must have the form name@domain.")
			return
		}
		o.UserPrincipalName, o.MailNickname = body.UserPrincipalName, body.MailNickname
		create = func(o directory.Object) (directory.Object, error) {
			return p.dir.CreateUser(o, body.PasswordProfile.Password)
		}
		status, code = http.StatusBadRequest, "Request_BadRequest"
		conflict = "Another object with the same value for property userPrincipalName already exists."
	case directory.KindGroup:
		if !require(w, "Group", prop{"displayName", body.DisplayName != ""},
			prop{"mailEnabled", body.MailEnabled != nil}, prop{"mailNickname", body.MailNickname != ""},
			prop{"securityEnabled", body.SecurityEnabled != nil}) {
			return
		}
		o.MailNickname, o.Description = body.MailNickname, body.Description
		o.MailEnabled, o.SecurityEnabled = *body.MailEnabled, *body.SecurityEnabled
	}
	created, err := create(o)
	switch {
	case errors.Is(err, directory.ErrConflict):
		writeError(w, status, code, conflict)
	case errors.Is(err, directory.ErrNotFound): // nothing is looked up at creation but the references
		writeError(w, http.StatusBadRequest, "Request_BadRequest",
			"An object named in owners@odata.bind or members@odata.bind does not exist or cannot have that role.")
	case err != nil:
		internalError(w, err)
	default:
		gateway.WriteJSON(w, http.StatusCreated, wire(created))
	}
}

// serveUpdate is PATCH: only the properties the body names change,
// which is why the fields are pointers - nil means "not mentioned",
// and false or "" would otherwise be indistinguishable from it.
func (p *Plane) serveUpdate(w http.ResponseWriter, r *http.Request) {
	o, ok := p.target(w, r)
	if !ok {
		return
	}
	var body struct {
		DisplayName     *string `json:"displayName"`
		AccountEnabled  *bool   `json:"accountEnabled"`
		MailNickname    *string `json:"mailNickname"`
		Description     *string `json:"description"`
		PasswordProfile *struct {
			Password string `json:"password"`
		} `json:"passwordProfile"`
	}
	raw, ok := readBody(w, r, &body)
	if !ok {
		return
	}
	if body.DisplayName != nil && *body.DisplayName == "" {
		writeError(w, http.StatusBadRequest, "Request_BadRequest", "The displayName cannot be empty.")
		return
	}
	props := extras(o.Kind, raw)
	_, err := p.dir.Update(o.ID, func(o *directory.Object) error {
		if len(props) > 0 && o.Props == nil {
			o.Props = make(map[string]json.RawMessage)
		}
		maps.Copy(o.Props, props) // a null is kept too: it is how a client clears a property
		if body.DisplayName != nil {
			o.DisplayName = *body.DisplayName
		}
		if body.AccountEnabled != nil {
			o.AccountEnabled = *body.AccountEnabled
		}
		if body.MailNickname != nil && (o.Kind == directory.KindUser || o.Kind == directory.KindGroup) {
			o.MailNickname = *body.MailNickname
		}
		if body.Description != nil && o.Kind == directory.KindGroup {
			o.Description = *body.Description
		}
		return nil
	})
	if err == nil && body.PasswordProfile != nil && body.PasswordProfile.Password != "" && o.Kind == directory.KindUser {
		err = p.dir.SetUserPassword(o.ID, body.PasswordProfile.Password)
	}
	if err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// serveDelete removes an object; an application takes its service
// principal with it. The identities armite.yaml declares are the way
// back in after any mistake, so Graph may change them but not delete
// them.
func (p *Plane) serveDelete(w http.ResponseWriter, r *http.Request) {
	o, ok := p.target(w, r)
	if !ok {
		return
	}
	if p.configured(o) {
		writeError(w, http.StatusForbidden, "Authorization_RequestDenied",
			"'"+o.DisplayName+"' is declared in the Armite configuration and cannot be deleted through Graph; remove it from armite.yaml.")
		return
	}
	if err := p.dir.Delete(o.ID); err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// configured reports whether o belongs to an identity the configuration
// declares: a client's application or service principal, or the managed
// identity.
func (p *Plane) configured(o directory.Object) bool {
	if o.AppID == "" {
		return false
	}
	for _, c := range p.cfg.Clients {
		if strings.EqualFold(c.ID, o.AppID) {
			return true
		}
	}
	return strings.EqualFold(p.cfg.ManagedIdentity.ClientID, o.AppID)
}

// credentialTarget is target for the two kinds that have passwords.
func (p *Plane) credentialTarget(w http.ResponseWriter, r *http.Request, action string) (directory.Object, bool) {
	o, ok := p.target(w, r)
	if !ok {
		return directory.Object{}, false
	}
	if o.Kind != directory.KindApplication && o.Kind != directory.KindServicePrincipal {
		writeError(w, http.StatusBadRequest, "BadRequest", "Resource not found for the segment '"+action+"'.")
		return directory.Object{}, false
	}
	return o, true
}

// serveAddPassword creates a client secret and shows it, once: the
// response is the only place secretText ever appears. Without dates the
// credential starts now and lasts two years, Graph's default.
func (p *Plane) serveAddPassword(w http.ResponseWriter, r *http.Request) {
	o, ok := p.credentialTarget(w, r, "addPassword")
	if !ok {
		return
	}
	var body struct {
		PasswordCredential struct {
			DisplayName   string     `json:"displayName"`
			StartDateTime *time.Time `json:"startDateTime"`
			EndDateTime   *time.Time `json:"endDateTime"`
		} `json:"passwordCredential"`
	}
	if !decode(w, r, &body) {
		return
	}
	start := p.now().UTC().Truncate(time.Second)
	if t := body.PasswordCredential.StartDateTime; t != nil {
		start = t.UTC()
	}
	end := start.AddDate(2, 0, 0)
	if t := body.PasswordCredential.EndDateTime; t != nil {
		end = t.UTC()
	}
	if !end.After(start) {
		writeError(w, http.StatusBadRequest, "Request_BadRequest",
			"The endDateTime of a password credential must be after its startDateTime.")
		return
	}
	secret, cred, err := p.dir.AddPassword(o.ID, body.PasswordCredential.DisplayName, start, end)
	if err != nil {
		internalError(w, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{
		"@odata.context":      p.cfg.GraphBaseURL() + "/v1.0/$metadata#microsoft.graph.passwordCredential",
		"customKeyIdentifier": nil,
		"displayName":         cred.DisplayName,
		"endDateTime":         cred.End.UTC().Format(time.RFC3339),
		"hint":                cred.Hint,
		"keyId":               cred.KeyID,
		"secretText":          secret,
		"startDateTime":       cred.Start.UTC().Format(time.RFC3339),
	})
}

// serveRemovePassword deletes one credential by its keyId.
func (p *Plane) serveRemovePassword(w http.ResponseWriter, r *http.Request) {
	o, ok := p.credentialTarget(w, r, "removePassword")
	if !ok {
		return
	}
	var body struct {
		KeyID string `json:"keyId"`
	}
	if !decode(w, r, &body) {
		return
	}
	err := p.dir.RemovePassword(o.ID, body.KeyID)
	switch {
	case errors.Is(err, directory.ErrNotFound): // the object exists: it is the key that does not
		writeError(w, http.StatusBadRequest, "Request_BadRequest",
			"No password credential found with keyId '"+body.KeyID+"'.")
	case err != nil:
		internalError(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// internalError is the plane's own failure: logged with detail, told to
// the client without it.
func internalError(w http.ResponseWriter, err error) {
	log.Printf("graph: %v", err)
	writeError(w, http.StatusInternalServerError, "Service_InternalServerError",
		"An internal error occurred in the directory.")
}
