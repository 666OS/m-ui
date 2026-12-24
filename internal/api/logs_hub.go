package api

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/666OS/m-ui/internal/mihomo"
)

type logLevelRank int

const (
	rankDebug logLevelRank = iota
	rankInfo
	rankWarning
	rankError
)

func parseLogLevelRank(level string) logLevelRank {
	switch level {
	case "info":
		return rankInfo
	case "warning", "warn":
		return rankWarning
	case "error", "err", "fatal", "panic":
		return rankError
	default:
		return rankDebug
	}
}

func rankToStreamLevel(r logLevelRank) string {
	switch r {
	case rankInfo:
		return "info"
	case rankWarning:
		return "warning"
	case rankError:
		return "error"
	default:
		return "debug"
	}
}

type logSubscriber struct {
	minRank logLevelRank
	ch      chan []byte
	errCh   chan error
}

type logHub struct {
	mu            sync.Mutex
	streamFn      func(ctx context.Context, level string, onEntry func(mihomo.LogEntry) error) error
	subs          map[*logSubscriber]struct{}
	cancel        context.CancelFunc
	upstreamLevel logLevelRank
	gen           uint64
}

func newLogHub(streamFn func(ctx context.Context, level string, onEntry func(mihomo.LogEntry) error) error) *logHub {
	return &logHub{
		streamFn: streamFn,
		subs:     make(map[*logSubscriber]struct{}),
	}
}

func (h *logHub) subscribe(minLevel string) (*logSubscriber, func()) {
	sub := &logSubscriber{
		minRank: parseLogLevelRank(minLevel),
		ch:      make(chan []byte, 128),
		errCh:   make(chan error, 1),
	}

	h.mu.Lock()
	h.subs[sub] = struct{}{}
	needRestart := h.cancel == nil || sub.minRank < h.upstreamLevel
	if needRestart {
		h.startUpstreamLocked(h.lowestLevelLocked())
	}
	h.mu.Unlock()

	unsub := func() {
		h.mu.Lock()
		delete(h.subs, sub)
		if len(h.subs) == 0 {
			if h.cancel != nil {
				h.cancel()
				h.cancel = nil
			}
		} else if h.cancel != nil {
			if next := h.lowestLevelLocked(); next > h.upstreamLevel {
				h.startUpstreamLocked(next)
			}
		}
		h.mu.Unlock()
	}
	return sub, unsub
}

func (h *logHub) lowestLevelLocked() logLevelRank {
	lowest := rankError
	for s := range h.subs {
		if s.minRank < lowest {
			lowest = s.minRank
		}
	}
	return lowest
}

func (h *logHub) startUpstreamLocked(level logLevelRank) {
	if h.cancel != nil {
		h.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.upstreamLevel = level
	h.gen++
	gen := h.gen
	levelStr := rankToStreamLevel(level)

	go func() {
		err := h.streamFn(ctx, levelStr, func(entry mihomo.LogEntry) error {
			b, mErr := json.Marshal(entry)
			if mErr != nil {
				return nil
			}
			frame := make([]byte, 0, len(b)+20)
			frame = append(frame, "event: log\ndata: "...)
			frame = append(frame, b...)
			frame = append(frame, '\n', '\n')
			entryRank := parseLogLevelRank(entry.Level)

			h.mu.Lock()
			if h.gen != gen {
				h.mu.Unlock()
				return context.Canceled
			}
			for s := range h.subs {
				if h.upstreamLevel < s.minRank && entryRank < s.minRank {
					continue
				}
				select {
				case s.ch <- frame:
				default:
					select {
					case <-s.ch:
					default:
					}
					select {
					case s.ch <- frame:
					default:
					}
				}
			}
			h.mu.Unlock()
			return nil
		})

		h.mu.Lock()
		if h.gen != gen {
			h.mu.Unlock()
			return
		}
		h.cancel = nil
		if err != nil && ctx.Err() == nil {
			for s := range h.subs {
				select {
				case s.errCh <- err:
				default:
				}
			}
		}
		h.mu.Unlock()
	}()
}
