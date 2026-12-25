package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/realityprobe"
)

const realityScanRetryAfterSec = "5"

func newDefaultRealityScanner() *realityprobe.Scanner {
	sc, err := realityprobe.NewDefaultScanner()
	if err != nil {
		return nil
	}
	return sc
}

func (s *Server) handleCheckRealityTargets(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeErr(w, errs.New(
			errs.CodeValidationError,
			"custom target parameters are not allowed",
			"call POST /api/inbounds/reality-targets/check without query parameters",
			nil,
		))
		return
	}

	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
		if err != nil {
			writeErr(w, errs.New(errs.CodeValidationError, "failed to read request body", "send an empty body or {}", err))
			return
		}
		if len(raw) > 4096 {
			writeErr(w, errs.New(errs.CodeValidationError, "request body not allowed for reality target check", "send an empty body or {}", nil))
			return
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 {
			if err := requireJSONContentType(r); err != nil {
				writeErr(w, err)
				return
			}
			var empty struct{}
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&empty); err != nil {
				writeErr(w, errs.New(
					errs.CodeValidationError,
					"custom targets are not allowed in reality target check",
					"send an empty body or {}",
					err,
				))
				return
			}
			var extra any
			if err := dec.Decode(&extra); err != io.EOF {
				writeErr(w, errs.New(errs.CodeValidationError, "invalid request body", "send an empty body or {}", nil))
				return
			}
		}
	}

	sc := s.realityScanner
	if sc == nil {
		var err error
		sc, err = realityprobe.NewDefaultScanner()
		if err != nil {
			writeErr(w, err)
			return
		}
	}

	report, err := sc.Scan(r.Context())
	if err != nil {
		if errors.Is(err, realityprobe.ErrScanInProgress) {
			w.Header().Set("Retry-After", realityScanRetryAfterSec)
			writeErr(w, errs.New(
				errs.CodeRateLimited,
				"reality target scan already in progress",
				"wait a few seconds before retrying",
				nil,
			))
			return
		}
		if r.Context().Err() != nil {
			return
		}
		writeErr(w, err)
		return
	}

	writeOK(w, http.StatusOK, report)
}
