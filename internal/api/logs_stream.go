package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	sseHeartbeatInterval = 15 * time.Second
	sseFlushInterval     = 50 * time.Millisecond
)

func (s *Server) handleStreamLogs(w http.ResponseWriter, r *http.Request) {
	level := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("level")))
	if level != "" {
		switch level {
		case "debug", "info", "warning", "error":
		default:
			writeErr(w, errs.New(errs.CodeValidationError, fmt.Sprintf("invalid level %q", level), "use debug, info, warning, or error", nil))
			return
		}
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, errs.New(errs.CodeMihomoUnavailable, "streaming is not supported by this response writer", "check reverse proxy configuration", nil))
		return
	}

	sub, unsub := s.logHub.subscribe(level)
	defer unsub()

	headers := w.Header()
	headers.Set("Content-Type", "text/event-stream")
	headers.Set("Cache-Control", "no-store")
	headers.Set("Connection", "keep-alive")
	headers.Set("X-Accel-Buffering", "no")
	headers.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	heartbeat := time.NewTicker(sseHeartbeatInterval)
	defer heartbeat.Stop()

	flushTimer := time.NewTimer(sseFlushInterval)
	if !flushTimer.Stop() {
		<-flushTimer.C
	}
	defer flushTimer.Stop()

	dirty := false
	firstFrame := true

	for {
		select {
		case <-r.Context().Done():
			return
		case err := <-sub.errCh:
			if err != nil && r.Context().Err() == nil {
				b, _ := json.Marshal(map[string]string{"message": err.Error()})
				_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", b)
				flusher.Flush()
			}
			return
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
			if dirty {
				if !flushTimer.Stop() {
					select {
					case <-flushTimer.C:
					default:
					}
				}
				dirty = false
			}
		case <-flushTimer.C:
			if dirty {
				flusher.Flush()
				dirty = false
			}
		case frame := <-sub.ch:
			if _, err := w.Write(frame); err != nil {
				return
			}
			drained := 0
			for drained < 32 {
				select {
				case more := <-sub.ch:
					if _, err := w.Write(more); err != nil {
						return
					}
					drained++
				default:
					drained = 32
				}
			}
			if firstFrame {
				firstFrame = false
				flusher.Flush()
				dirty = false
				continue
			}
			if !dirty {
				dirty = true
				flushTimer.Reset(sseFlushInterval)
			}
		}
	}
}
