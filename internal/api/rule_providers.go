package api

import (
	"net/http"

	"github.com/666OS/m-ui/internal/store"
)

func (s *Server) handleListRuleProviders(w http.ResponseWriter, r *http.Request) {
	items, err := s.app.ListRuleProviders(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, items)
}

func (s *Server) handleCreateRuleProvider(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name            string `json:"name"`
		Type            string `json:"type"`
		Behavior        string `json:"behavior"`
		Format          string `json:"format"`
		URL             string `json:"url"`
		Path            string `json:"path"`
		IntervalSeconds int    `json:"interval_seconds"`
		Proxy           string `json:"proxy"`
		SizeLimit       int64  `json:"size_limit"`
		Payload         string `json:"payload"`
		Enabled         *bool  `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	created, err := s.app.CreateRuleProvider(r.Context(), store.RuleProvider{
		Name:            body.Name,
		Type:            body.Type,
		Behavior:        body.Behavior,
		Format:          body.Format,
		URL:             body.URL,
		Path:            body.Path,
		IntervalSeconds: body.IntervalSeconds,
		Proxy:           body.Proxy,
		SizeLimit:       body.SizeLimit,
		Payload:         body.Payload,
		Enabled:         enabled,
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateRuleProvider(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body struct {
		Name            string `json:"name"`
		Type            string `json:"type"`
		Behavior        string `json:"behavior"`
		Format          string `json:"format"`
		URL             string `json:"url"`
		Path            string `json:"path"`
		IntervalSeconds int    `json:"interval_seconds"`
		Proxy           string `json:"proxy"`
		SizeLimit       int64  `json:"size_limit"`
		Payload         string `json:"payload"`
		Enabled         *bool  `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	updated, err := s.app.UpdateRuleProvider(r.Context(), store.RuleProvider{
		ID:              id,
		Name:            body.Name,
		Type:            body.Type,
		Behavior:        body.Behavior,
		Format:          body.Format,
		URL:             body.URL,
		Path:            body.Path,
		IntervalSeconds: body.IntervalSeconds,
		Proxy:           body.Proxy,
		SizeLimit:       body.SizeLimit,
		Payload:         body.Payload,
		Enabled:         enabled,
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, updated)
}

func (s *Server) handleSetRuleProviderEnabled(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	updated, err := s.app.SetRuleProviderEnabled(r.Context(), id, body.Enabled)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteRuleProvider(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.app.DeleteRuleProvider(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]int64{"deleted": id})
}

func (s *Server) handleRefreshRuleProvider(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.app.RefreshRuleProvider(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]int64{"refreshed": id})
}
