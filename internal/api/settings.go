package api

import (
	"net/http"
)

// handleSettings answers GET /v1/settings (Service.Settings).
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := s.Settings(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleZones answers GET /v1/zones (Service.Zones).
func (s *Server) handleZones(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := s.Zones(r.Context(), p.org)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleSetting answers GET /v1/settings/{key} (Service.Setting).
func (s *Server) handleSetting(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := s.Setting(r.Context(), p.as(r.Context()), r.PathValue("key"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handlePutSettings answers PUT /v1/settings (Service.SaveSettings); with
// ?dry_run=true it only reports what the save would do.
func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request, p principal) {
	dryRun, ok := dryRunParam(w, r)
	if !ok {
		return
	}
	var req SettingsRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.SaveSettings(r.Context(), p.as(r.Context()), req, dryRun)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
