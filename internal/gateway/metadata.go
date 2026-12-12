package gateway

import (
	"net/http"
	"strings"

	"github.com/ioflux-org/armite/internal/azerr"
	"github.com/ioflux-org/armite/internal/config"
)

// endpointsDocument is the cloud description ARM serves anonymously at
// /metadata/endpoints. az cloud register and Terraform's metadata_host
// read it to learn where to log in, which audience to request and where
// the resource manager is - which is why it cannot sit behind
// authentication: nobody holds a token yet.
type endpointsDocument struct {
	Name                     string            `json:"name"`
	Authentication           authentication    `json:"authentication"`
	ResourceManager          string            `json:"resourceManager"`
	MicrosoftGraphResourceID string            `json:"microsoftGraphResourceId"`
	Suffixes                 map[string]string `json:"suffixes"`
}

type authentication struct {
	LoginEndpoint    string   `json:"loginEndpoint"`
	Audiences        []string `json:"audiences"`
	Tenant           string   `json:"tenant"`
	IdentityProvider string   `json:"identityProvider"`
}

// endpointsFor builds the document from config. Trailing slashes follow
// real ARM's 2022-09-01 document: resourceManager and
// microsoftGraphResourceId end in one, loginEndpoint does not (clients
// append "/{tenant}/…" to it, and with a slash here every token request
// starts with "//"). suffixes.keyVaultDns is how az reaches a vault's
// data plane: it appends the suffix to the vault name, so the suffix
// carries the port.
func endpointsFor(cfg config.Config) endpointsDocument {
	return endpointsDocument{
		Name: "Armite",
		Authentication: authentication{
			LoginEndpoint:    cfg.LoginBaseURL(),
			Audiences:        []string{strings.TrimSuffix(cfg.ARMAudience, "/") + "/"},
			Tenant:           "common",
			IdentityProvider: "AAD",
		},
		ResourceManager: cfg.ARMBaseURL() + "/",
		// az builds its Graph client from this: the directory plane, so
		// az ad and the principal names in az role assignment list work.
		MicrosoftGraphResourceID: cfg.GraphBaseURL() + "/",
		// Clients build "{account}.blob." + this suffix to reach a storage
		// account; Terraform refuses to start without it.
		Suffixes: map[string]string{
			"keyVaultDns": cfg.VaultDNSSuffix(),
			"storage":     cfg.StorageSuffix(),
		},
	}
}

// serveEndpoints answers GET /metadata/endpoints. api-version 2022-09-01
// is this cloud's document (az cloud register, Terraform); 2019-05-01 is
// the same document in a list, the shape ARM_CLOUD_METADATA_URL expects.
// Any other well-formed version gets the single document: Armite
// keeps no version matrix here either. One property does follow the
// version: before 2022-09-01 loginEndpoint ends in a slash, as it does
// in Azure's own documents.
func serveEndpoints(cfg config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			azerr.WriteError(w, http.StatusMethodNotAllowed, azerr.CodeMethodNotAllowed,
				"The method '"+r.Method+"' is not allowed on '"+r.URL.Path+"'.")
			return
		}
		version := r.URL.Query().Get("api-version")
		if version == "" {
			azerr.WriteError(w, http.StatusBadRequest, azerr.CodeMissingApiVersionParameter,
				"The api-version query parameter (?api-version=) is required for all requests.")
			return
		}
		doc := endpointsFor(cfg)
		// API versions are dates, so they compare as strings.
		if version < "2022-09-01" {
			doc.Authentication.LoginEndpoint += "/"
		}
		if version == "2019-05-01" {
			WriteJSON(w, http.StatusOK, []endpointsDocument{doc})
			return
		}
		WriteJSON(w, http.StatusOK, doc)
	})
}
