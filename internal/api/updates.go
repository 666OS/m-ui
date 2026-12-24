package api

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/666OS/m-ui/internal/errs"
)

func (s *Server) handleGetUpdates(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	if s.nowFn != nil {
		now = s.nowFn()
	}
	report := s.app.CheckUpdates(r.Context(), s.updatesClient, now, false)
	writeOK(w, http.StatusOK, report)
}

func (s *Server) handleUpdateCore(w http.ResponseWriter, r *http.Request) {
	if !s.coreUpdateMu.TryLock() {
		writeErr(w, errs.New(errs.CodeConflict, "mihomo core update already in progress", "wait for the current update to finish", nil))
		return
	}
	defer s.coreUpdateMu.Unlock()

	var body struct {
		Version string `json:"version"`
	}
	if r.Body != nil {
		defer func() { _ = r.Body.Close() }()
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil && err != io.EOF {
			writeErr(w, errs.New(errs.CodeValidationError, "invalid request body", "send JSON like {\"version\":\"v1.19.20\"} or an empty body", err))
			return
		}
	}

	res, err := s.app.UpdateMihomoCore(r.Context(), s.updatesClient, body.Version)
	if err != nil {
		writeErr(w, err)
		return
	}

	s.app.ClearMihomoUpdateCache()
	writeOK(w, http.StatusOK, res)
}
