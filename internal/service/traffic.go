package service

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/store"
)

const (
	maxRateHistory      = 60
	defaultSeenGraceTTL = 30 * time.Second
)

type RatePoint struct {
	T    int64 `json:"t"`
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type connSample struct {
	up          int64
	down        int64
	userID      int64
	inboundName string
	lastSeenAt  time.Time
	gen         uint64
	active      bool
}

type TrafficCollector struct {
	index             atomic.Pointer[map[string]map[string]int64]
	soleUser          atomic.Pointer[map[string]int64]
	memoryBytes       atomic.Int64
	activeConnections atomic.Int64
	uploadRateBps     atomic.Int64
	downloadRateBps   atomic.Int64
	nowFn             func() time.Time
	seenGraceTTL      time.Duration

	mu                sync.Mutex
	gen               uint64
	seen              map[string]connSample
	pending           map[int64]store.TrafficDelta
	pendingInbound    map[string]store.TrafficDelta
	pendingDaily      store.TrafficDelta
	seedNextSnapshot  bool
	hasRateBase       bool
	lastSampleAt      time.Time
	lastUploadTotal   int64
	lastDownloadTotal int64
	rateHistory       []RatePoint
}

func (c *TrafficCollector) RuntimeStats() (memoryBytes int64, activeConnections int) {
	return c.memoryBytes.Load(), int(c.activeConnections.Load())
}

func (c *TrafficCollector) RuntimeRates() (uploadRateBps int64, downloadRateBps int64) {
	return c.uploadRateBps.Load(), c.downloadRateBps.Load()
}

func (c *TrafficCollector) RateHistory() []RatePoint {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.rateHistory) == 0 {
		return []RatePoint{}
	}
	out := make([]RatePoint, len(c.rateHistory))
	copy(out, c.rateHistory)
	return out
}

func (c *TrafficCollector) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

func NewTrafficCollector() *TrafficCollector {
	c := &TrafficCollector{
		seen:           map[string]connSample{},
		pending:        map[int64]store.TrafficDelta{},
		pendingInbound: map[string]store.TrafficDelta{},
	}
	empty := map[string]map[string]int64{}
	c.index.Store(&empty)
	emptySole := map[string]int64{}
	c.soleUser.Store(&emptySole)
	return c
}

func (c *TrafficCollector) SetIndex(idx map[string]map[string]int64) {
	if idx == nil {
		idx = map[string]map[string]int64{}
	}
	cp := idx
	c.index.Store(&cp)
}

func (c *TrafficCollector) SetSoleUserIndex(idx map[string]int64) {
	if idx == nil {
		idx = map[string]int64{}
	}
	cp := idx
	c.soleUser.Store(&cp)
}

func (c *TrafficCollector) lookupSoleUser(inboundName string) (int64, bool) {
	if inboundName == "" {
		return 0, false
	}
	tbl := c.soleUser.Load()
	if tbl == nil {
		return 0, false
	}
	uid, ok := (*tbl)[inboundName]
	return uid, ok
}

func (c *TrafficCollector) lookupUser(inboundName, inboundKey string) (int64, bool) {
	if inboundName == "" || inboundKey == "" {
		return 0, false
	}
	tbl := c.index.Load()
	if tbl == nil {
		return 0, false
	}
	inner, ok := (*tbl)[inboundName]
	if !ok {
		return 0, false
	}
	uid, ok := inner[inboundKey]
	return uid, ok
}

func (c *TrafficCollector) graceTTL() time.Duration {
	if c.seenGraceTTL > 0 {
		return c.seenGraceTTL
	}
	return defaultSeenGraceTTL
}

func (c *TrafficCollector) MarkStreamConnected() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seedNextSnapshot = true
}

func (c *TrafficCollector) ProcessSnapshot(snap mihomo.ConnectionSnapshot) {
	if snap.Memory > 0 {
		c.memoryBytes.Store(snap.Memory)
	}
	c.activeConnections.Store(int64(len(snap.Connections)))

	c.mu.Lock()
	defer c.mu.Unlock()

	c.gen++
	gen := c.gen
	now := c.now()
	seedOnly := c.seedNextSnapshot
	c.seedNextSnapshot = false

	c.updateRatesLocked(snap.UploadTotal, snap.DownloadTotal, now)

	for _, conn := range snap.Connections {
		if conn.ID == "" {
			continue
		}

		uid, ok := c.lookupUser(conn.Metadata.InboundName, conn.Metadata.InboundUser)
		if !ok && conn.Metadata.InboundUser == "" {
			uid, ok = c.lookupSoleUser(conn.Metadata.InboundName)
		}
		prev, hadPrev := c.seen[conn.ID]
		if !ok {
			if hadPrev && prev.userID > 0 {
				uid = prev.userID
				ok = true
			}
		}

		c.seen[conn.ID] = connSample{
			up:          conn.Upload,
			down:        conn.Download,
			userID:      uid,
			inboundName: conn.Metadata.InboundName,
			lastSeenAt:  now,
			gen:         gen,
			active:      true,
		}

		if !ok {
			continue
		}

		var dUp, dDown int64
		if !hadPrev {
			if seedOnly {
				continue
			}
			dUp = conn.Upload
			dDown = conn.Download
		} else {
			if conn.Upload >= prev.up {
				dUp = conn.Upload - prev.up
			} else {
				dUp = conn.Upload
			}
			if conn.Download >= prev.down {
				dDown = conn.Download - prev.down
			} else {
				dDown = conn.Download
			}
		}

		if dUp > 0 || dDown > 0 {
			cur := c.pending[uid]
			cur.Up += dUp
			cur.Down += dDown
			c.pending[uid] = cur
			if conn.Metadata.InboundName != "" {
				curIn := c.pendingInbound[conn.Metadata.InboundName]
				curIn.Up += dUp
				curIn.Down += dDown
				c.pendingInbound[conn.Metadata.InboundName] = curIn
			}
			c.pendingDaily.Up += dUp
			c.pendingDaily.Down += dDown
		}
	}

	if len(c.seen) > 0 {
		ttl := c.graceTTL()
		for id, s := range c.seen {
			if s.gen == gen {
				continue
			}
			if now.Sub(s.lastSeenAt) > ttl {
				delete(c.seen, id)
				continue
			}
			if s.active {
				s.active = false
				c.seen[id] = s
			}
		}
	}
}

func (c *TrafficCollector) updateRatesLocked(upTotal, downTotal int64, now time.Time) {
	if !c.hasRateBase {
		c.hasRateBase = true
		c.lastSampleAt = now
		c.lastUploadTotal = upTotal
		c.lastDownloadTotal = downTotal
		c.uploadRateBps.Store(0)
		c.downloadRateBps.Store(0)
		return
	}
	du := upTotal - c.lastUploadTotal
	dd := downTotal - c.lastDownloadTotal
	if du < 0 || dd < 0 {
		c.lastSampleAt = now
		c.lastUploadTotal = upTotal
		c.lastDownloadTotal = downTotal
		c.uploadRateBps.Store(0)
		c.downloadRateBps.Store(0)
		c.appendRatePointLocked(RatePoint{T: now.Unix(), Up: 0, Down: 0})
		return
	}
	dt := now.Sub(c.lastSampleAt).Seconds()
	if dt <= 0 {
		return
	}
	upRate := int64(float64(du) / dt)
	downRate := int64(float64(dd) / dt)
	c.uploadRateBps.Store(upRate)
	c.downloadRateBps.Store(downRate)
	c.lastSampleAt = now
	c.lastUploadTotal = upTotal
	c.lastDownloadTotal = downTotal
	c.appendRatePointLocked(RatePoint{T: now.Unix(), Up: upRate, Down: downRate})
}

func (c *TrafficCollector) appendRatePointLocked(pt RatePoint) {
	c.rateHistory = append(c.rateHistory, pt)
	if len(c.rateHistory) > maxRateHistory {
		copy(c.rateHistory, c.rateHistory[len(c.rateHistory)-maxRateHistory:])
		c.rateHistory = c.rateHistory[:maxRateHistory]
	}
}

func (c *TrafficCollector) DrainPending() map[int64]store.TrafficDelta {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pending) == 0 {
		return nil
	}
	out := c.pending
	c.pending = map[int64]store.TrafficDelta{}
	return out
}

func (c *TrafficCollector) RestorePending(deltas map[int64]store.TrafficDelta) {
	if len(deltas) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for uid, d := range deltas {
		cur := c.pending[uid]
		cur.Up += d.Up
		cur.Down += d.Down
		c.pending[uid] = cur
	}
}

func (c *TrafficCollector) DrainPendingAll() (map[int64]store.TrafficDelta, map[string]store.TrafficDelta, store.TrafficDelta) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var users map[int64]store.TrafficDelta
	if len(c.pending) > 0 {
		users = c.pending
		c.pending = map[int64]store.TrafficDelta{}
	}
	var inbounds map[string]store.TrafficDelta
	if len(c.pendingInbound) > 0 {
		inbounds = c.pendingInbound
		c.pendingInbound = map[string]store.TrafficDelta{}
	}
	daily := c.pendingDaily
	c.pendingDaily = store.TrafficDelta{}
	return users, inbounds, daily
}

func (c *TrafficCollector) RestorePendingAll(
	users map[int64]store.TrafficDelta,
	inbounds map[string]store.TrafficDelta,
	daily store.TrafficDelta,
) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for uid, d := range users {
		cur := c.pending[uid]
		cur.Up += d.Up
		cur.Down += d.Down
		c.pending[uid] = cur
	}
	for name, d := range inbounds {
		cur := c.pendingInbound[name]
		cur.Up += d.Up
		cur.Down += d.Down
		c.pendingInbound[name] = cur
	}
	c.pendingDaily.Up += daily.Up
	c.pendingDaily.Down += daily.Down
}

func (c *TrafficCollector) ResetUser(userID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.pending, userID)
}

func (c *TrafficCollector) ActiveConnIDsByUser(userID int64) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ids []string
	for id, s := range c.seen {
		if s.active && s.userID == userID {
			ids = append(ids, id)
		}
	}
	return ids
}

func (c *TrafficCollector) ActiveConnIDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	ids := make([]string, 0, len(c.seen))
	for id, s := range c.seen {
		if s.active {
			ids = append(ids, id)
		}
	}
	return ids
}

func (c *TrafficCollector) ActiveConnIDsByInbound(inboundName string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ids []string
	for id, s := range c.seen {
		if s.active && s.inboundName == inboundName {
			ids = append(ids, id)
		}
	}
	return ids
}

func (c *TrafficCollector) ActiveConnIDsByUserAndInbounds(userID int64, inboundNames []string) []string {
	if len(inboundNames) == 0 {
		return nil
	}
	wanted := make(map[string]struct{}, len(inboundNames))
	for _, name := range inboundNames {
		if name != "" {
			wanted[name] = struct{}{}
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var ids []string
	for id, s := range c.seen {
		if s.active && s.userID == userID {
			if _, ok := wanted[s.inboundName]; ok {
				ids = append(ids, id)
			}
		}
	}
	return ids
}
