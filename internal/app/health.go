package app

import (
	"encoding/json"
	"net/http"
)

// Health is the body of the health endpoint.
type Health struct {
	Status  string `json:"status"`  // always "ok": a server that is not ready is silent
	Version string `json:"version"` // the build, as "armite version" prints it
	Storage string `json:"storage"` // who serves storage: "managed", "byo" or "off"
}

// healthHandler answers config.HealthPath: GET or HEAD, no token. The
// answer cannot change while the server runs, so it is encoded once.
// The handler sits outside httplog.Wrap: a probe every few seconds
// would bury the requests the log is read for.
func healthHandler(h Health) http.Handler {
	body, _ := json.Marshal(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(body)
	})
}
