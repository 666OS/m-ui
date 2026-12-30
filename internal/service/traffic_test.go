package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/cert"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
	"github.com/coder/websocket"
)

func TestTrafficCollectorDeltaAndAttribution(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	c := NewTrafficCollector()
	c.nowFn = func() time.Time { return now }
	c.SetIndex(map[string]map[string]int64{
		"vless-1": {"alice": 1},
		"tuic-1":  {"33333333-3333-4333-8333-333333333333": 2},
	})

	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 100, Download: 500},
			{ID: "c2", Metadata: mihomo.ConnectionMetadata{InboundName: "tuic-1", InboundUser: "33333333-3333-4333-8333-333333333333"}, Upload: 20, Download: 80},
			{ID: "c3", Metadata: mihomo.ConnectionMetadata{InboundName: "unknown", InboundUser: "nobody"}, Upload: 999, Download: 999},
		},
	})

	now = now.Add(time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 150, Download: 700},
			{ID: "c2", Metadata: mihomo.ConnectionMetadata{InboundName: "tuic-1", InboundUser: "33333333-3333-4333-8333-333333333333"}, Upload: 10, Download: 30},
		},
	})

	if got := c.ActiveConnIDsByUser(1); !slices.Equal(got, []string{"c1"}) {
		t.Fatalf("ActiveConnIDsByUser(1) = %v, want [c1]", got)
	}
	if got := c.ActiveConnIDsByInbound("tuic-1"); !slices.Equal(got, []string{"c2"}) {
		t.Fatalf("ActiveConnIDsByInbound(tuic-1) = %v, want [c2]", got)
	}
	if len(c.seen) != 3 {
		t.Fatalf("expected c3 retained within grace TTL, len(seen)=%d", len(c.seen))
	}

	now = now.Add(defaultSeenGraceTTL + time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 150, Download: 700},
			{ID: "c2", Metadata: mihomo.ConnectionMetadata{InboundName: "tuic-1", InboundUser: "33333333-3333-4333-8333-333333333333"}, Upload: 10, Download: 30},
		},
	})
	if len(c.seen) != 2 {
		t.Fatalf("expected c3 pruned past grace TTL, len(seen)=%d", len(c.seen))
	}

	deltas := c.DrainPending()
	if deltas[1].Up != 150 || deltas[1].Down != 700 {
		t.Fatalf("alice delta = %+v, want {Up:150 Down:700}", deltas[1])
	}
	if deltas[2].Up != 30 || deltas[2].Down != 110 {
		t.Fatalf("tuic user delta = %+v, want {Up:30 Down:110}", deltas[2])
	}

	c.RestorePending(deltas)
	c.ResetUser(1)

	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 175, Download: 750},
		},
	})

	after := c.DrainPending()
	if after[1].Up != 25 || after[1].Down != 50 {
		t.Fatalf("alice post-reset delta = %+v, want {Up:25 Down:50}", after[1])
	}
	if after[2].Up != 30 || after[2].Down != 110 {
		t.Fatalf("tuic restored delta = %+v, want {Up:30 Down:110}", after[2])
	}
}

func TestStreamConnectionsAndResetTrafficIntegration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "mui-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "m.sock")
	dbPath := filepath.Join(dir, "m-ui.db")

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	u, err := st.CreateUser(ctx, "alice", "test", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	inb, err := st.CreateInbound(ctx, store.Inbound{
		Name: "vless-1", Protocol: "vless", Listen: "0.0.0.0", Port: 443, Enabled: true, ConfigJSON: "{}",
	})
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	if err := st.UpsertInboundUser(ctx, inb.ID, u.ID, "alice", `{"uuid":"11111111-1111-4111-8111-111111111111"}`); err != nil {
		t.Fatalf("UpsertInboundUser: %v", err)
	}

	var deletedID atomic.Value
	var framesSent atomic.Int32
	frame1Done := make(chan struct{})
	frame2Done := make(chan struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /connections", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")

		send := func(snap mihomo.ConnectionSnapshot) {
			data, _ := json.Marshal(snap)
			_ = conn.Write(r.Context(), websocket.MessageText, data)
		}

		send(mihomo.ConnectionSnapshot{
			Connections: []mihomo.Connection{
				{ID: "surviving-1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 100, Download: 200},
			},
		})
		framesSent.Add(1)
		close(frame1Done)

		send(mihomo.ConnectionSnapshot{
			Connections: []mihomo.Connection{
				{ID: "surviving-1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 150, Download: 280},
			},
		})
		framesSent.Add(1)
		close(frame2Done)

		<-r.Context().Done()
	})
	mux.HandleFunc("DELETE /connections/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		deletedID.Store(id)
		if id == "missing" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()

	client := mihomo.NewClient(sockPath)
	app := NewApp(st, config.DefaultPaths(dir, dir, "mihomo"), nil, client)
	if err := app.RefreshAttributionIndex(ctx); err != nil {
		t.Fatalf("RefreshAttributionIndex: %v", err)
	}

	go client.StreamConnections(ctx, 100, app.Collector().ProcessSnapshot)

	select {
	case <-frame1Done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for frame 1")
	}
	select {
	case <-frame2Done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for frame 2")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := app.FlushTraffic(ctx); err != nil {
			t.Fatalf("FlushTraffic: %v", err)
		}
		got, _, err := app.GetUser(ctx, u.ID)
		if err != nil {
			t.Fatalf("GetUser: %v", err)
		}
		if got.TrafficUp == 150 && got.TrafficDown == 280 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	got, _, err := app.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got.TrafficUp != 150 || got.TrafficDown != 280 {
		t.Fatalf("expected surviving connection totals 150/280 without double billing, got %d/%d", got.TrafficUp, got.TrafficDown)
	}

	reset, err := app.ResetUserTraffic(ctx, u.ID)
	if err != nil {
		t.Fatalf("ResetUserTraffic: %v", err)
	}
	if reset.TrafficUp != 0 || reset.TrafficDown != 0 {
		t.Fatalf("expected reset traffic 0/0, got %d/%d", reset.TrafficUp, reset.TrafficDown)
	}

	if err := client.DeleteConnection(ctx, "surviving-1"); err != nil {
		t.Fatalf("DeleteConnection(204): %v", err)
	}
	if deletedID.Load() != "surviving-1" {
		t.Fatalf("unexpected deleted id: %v", deletedID.Load())
	}
	if err := client.DeleteConnection(ctx, "missing"); err != nil {
		t.Fatalf("DeleteConnection(404): %v", err)
	}
}

func TestFlushTrafficAndResetUserTrafficConcurrency(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "race.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app := NewApp(st, config.DefaultPaths(dir, dir, "mihomo"), nil, &fakeController{})
	u, err := app.CreateUser(ctx, "alice", "", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	app.Collector().SetIndex(map[string]map[string]int64{
		"vless-1": {"alice": u.ID},
	})

	for iter := 0; iter < 40; iter++ {
		base := int64((iter + 1) * 1000)
		app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
			Connections: []mihomo.Connection{
				{ID: "c-race", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: base, Download: base * 2},
			},
		})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = app.FlushTraffic(ctx)
		}()
		go func() {
			defer wg.Done()
			_, _ = app.ResetUserTraffic(ctx, u.ID)
		}()
		wg.Wait()

		if err := app.FlushTraffic(ctx); err != nil {
			t.Fatalf("post-race FlushTraffic: %v", err)
		}
		got, _, err := app.GetUser(ctx, u.ID)
		if err != nil {
			t.Fatalf("GetUser: %v", err)
		}
		if got.TrafficUp != 0 || got.TrafficDown != 0 {
			t.Fatalf("iter %d: stale delta resurrected after ResetUserTraffic: up=%d down=%d", iter, got.TrafficUp, got.TrafficDown)
		}
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		var up, down int64
		for {
			select {
			case <-stop:
				return
			default:
				up += 10
				down += 20
				app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
					Connections: []mihomo.Connection{
						{ID: "c-stream", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: up, Download: down},
					},
				})
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = app.FlushTraffic(ctx)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 15; i++ {
			time.Sleep(time.Millisecond)
			_, _ = app.ResetUserTraffic(ctx, u.ID)
		}
	}()

	time.Sleep(30 * time.Millisecond)
	close(stop)
	wg.Wait()

	if _, err := app.ResetUserTraffic(ctx, u.ID); err != nil {
		t.Fatalf("final ResetUserTraffic: %v", err)
	}
	if err := app.FlushTraffic(ctx); err != nil {
		t.Fatalf("final FlushTraffic: %v", err)
	}
	finalU, _, _ := app.GetUser(ctx, u.ID)
	if finalU.TrafficUp != 0 || finalU.TrafficDown != 0 {
		t.Fatalf("expected 0/0 after final reset+flush, got %d/%d", finalU.TrafficUp, finalU.TrafficDown)
	}
}

func TestRenameUserAndUnbindInboundKicksAndAttribution(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	paths := config.DefaultPaths(filepath.Join(dir, "data"), filepath.Join(dir, "run"), "mihomo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctrl := &fakeController{}
	pipeline := mihomo.NewPipeline(paths, &fakeValidator{}, ctrl)
	app := NewApp(st, paths, pipeline, ctrl).WithPortChecker(func(string, int, string) error { return nil })

	c, err := app.GenerateSelfSignedCert(ctx, "tls-main", "example.com", 365)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	vlessInb, err := app.CreateInbound(ctx, store.Inbound{
		Name: "vless-1", Protocol: protocol.TypeVLESS, Port: 443, Enabled: true, ConfigJSON: testVLESSRealityConfigJSON,
	})
	if err != nil {
		t.Fatalf("create vless: %v", err)
	}
	tuicInb, err := app.CreateInbound(ctx, store.Inbound{
		Name: "tuic-1", Protocol: protocol.TypeTUIC, Port: 8443, Enabled: true, CertID: &c.ID,
	})
	if err != nil {
		t.Fatalf("create tuic: %v", err)
	}
	u, err := app.CreateUser(ctx, "alice", "note", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	bindings, err := app.ReplaceUserInbounds(ctx, u.ID, []int64{vlessInb.ID, tuicInb.ID})
	if err != nil {
		t.Fatalf("ReplaceUserInbounds: %v", err)
	}
	var tuicKey string
	for _, b := range bindings {
		if b.InboundID == tuicInb.ID {
			tuicKey = b.InboundKey
		}
	}

	app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "conn-vless", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 10, Download: 20},
			{ID: "conn-tuic", Metadata: mihomo.ConnectionMetadata{InboundName: "tuic-1", InboundUser: tuicKey}, Upload: 5, Download: 5},
		},
	})

	if _, err := app.UpdateUserWithLimits(ctx, u.ID, "bob", "note", true, false, nil, false, nil); err != nil {
		t.Fatalf("rename user: %v", err)
	}
	_, updatedBindings, err := app.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	for _, b := range updatedBindings {
		if b.InboundID == vlessInb.ID && b.InboundKey != "bob" {
			t.Fatalf("expected VLESS inbound_key updated to bob, got %q", b.InboundKey)
		}
		if b.InboundID == tuicInb.ID && b.InboundKey != tuicKey {
			t.Fatalf("expected TUIC inbound_key preserved (%q), got %q", tuicKey, b.InboundKey)
		}
	}
	kicked := ctrl.Deleted()
	slices.Sort(kicked)
	if !slices.Equal(kicked, []string{"conn-tuic", "conn-vless"}) {
		t.Fatalf("expected active connections kicked on rename, got %v", kicked)
	}

	app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "conn-bob-vless", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "bob"}, Upload: 100, Download: 200},
			{ID: "conn-bob-tuic", Metadata: mihomo.ConnectionMetadata{InboundName: "tuic-1", InboundUser: tuicKey}, Upload: 30, Download: 40},
		},
	})
	if err := app.FlushTraffic(ctx); err != nil {
		t.Fatalf("FlushTraffic: %v", err)
	}
	afterTraffic, _, _ := app.GetUser(ctx, u.ID)
	if afterTraffic.TrafficUp != 145 || afterTraffic.TrafficDown != 265 {
		t.Fatalf("expected attributed traffic 145/265, got %d/%d", afterTraffic.TrafficUp, afterTraffic.TrafficDown)
	}

	beforeUnbind := len(ctrl.Deleted())
	if _, err := app.ReplaceUserInbounds(ctx, u.ID, []int64{vlessInb.ID}); err != nil {
		t.Fatalf("ReplaceUserInbounds remove tuic: %v", err)
	}
	newKicks := ctrl.Deleted()[beforeUnbind:]
	if !slices.Equal(newKicks, []string{"conn-bob-tuic"}) {
		t.Fatalf("expected only conn-bob-tuic kicked on unbind, got %v", newKicks)
	}
	_ = cert.SourceSelfSigned
}

func TestRuntimeStatsKeepsLastNonZeroMemory(t *testing.T) {
	c := NewTrafficCollector()
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{Memory: 33406976, Connections: []mihomo.Connection{{ID: "c1"}, {ID: "c2"}}})
	mem, conns := c.RuntimeStats()
	if mem != 33406976 || conns != 2 {
		t.Fatalf("expected 33406976/2, got %d/%d", mem, conns)
	}
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{Memory: 0, Connections: nil})
	mem, conns = c.RuntimeStats()
	if mem != 33406976 || conns != 0 {
		t.Fatalf("expected memory preserved at 33406976 and conns=0, got %d/%d", mem, conns)
	}
}

func TestTrafficCollectorRates(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := NewTrafficCollector()
	c.nowFn = func() time.Time { return now }

	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		UploadTotal:   1000,
		DownloadTotal: 2000,
	})
	if up, down := c.RuntimeRates(); up != 0 || down != 0 {
		t.Fatalf("expected 0,0 on first frame, got %d,%d", up, down)
	}

	now = now.Add(2 * time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		UploadTotal:   3048,
		DownloadTotal: 6096,
	})
	if up, down := c.RuntimeRates(); up != 1024 || down != 2048 {
		t.Fatalf("expected 1024,2048 bps, got %d,%d", up, down)
	}

	now = now.Add(1 * time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		UploadTotal:   100,
		DownloadTotal: 200,
	})
	if up, down := c.RuntimeRates(); up != 0 || down != 0 {
		t.Fatalf("expected 0,0 after counter reset, got %d,%d", up, down)
	}

	now = now.Add(2 * time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		UploadTotal:   1100,
		DownloadTotal: 2200,
	})
	if up, down := c.RuntimeRates(); up != 500 || down != 1000 {
		t.Fatalf("expected 500,1000 bps after re-baseline, got %d,%d", up, down)
	}
}

type mockOverviewController struct {
	ver mihomo.VersionInfo
}

func (m mockOverviewController) Version(context.Context) (mihomo.VersionInfo, error) {
	return m.ver, nil
}
func (m mockOverviewController) ReloadConfig(context.Context, string) error { return nil }
func (m mockOverviewController) DeleteConnection(context.Context, string) error {
	return nil
}

func TestGetOverviewIncludesRatesAndNoConnectionsLeak(t *testing.T) {
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "")
	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app := NewApp(st, paths, nil, mockOverviewController{
		ver: mihomo.VersionInfo{Version: "v1.19.35", Meta: true},
	})
	now := time.Unix(1_700_000_000, 0)
	col := app.Collector()
	col.nowFn = func() time.Time { return now }
	col.ProcessSnapshot(mihomo.ConnectionSnapshot{UploadTotal: 0, DownloadTotal: 0})
	now = now.Add(2 * time.Second)
	col.ProcessSnapshot(mihomo.ConnectionSnapshot{
		UploadTotal:   4096,
		DownloadTotal: 8192,
		Connections: []mihomo.Connection{
			{ID: "secret-conn-id"},
		},
	})

	snap, err := app.GetOverview(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Runtime.UploadRateBps != 2048 || snap.Runtime.DownloadRateBps != 4096 {
		t.Fatalf("unexpected overview rates: up=%d down=%d", snap.Runtime.UploadRateBps, snap.Runtime.DownloadRateBps)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret-conn-id") || strings.Contains(string(raw), `"connections"`) {
		t.Fatalf("overview JSON must not leak connection details: %s", string(raw))
	}
	if len(snap.RateHistory) != 1 || snap.RateHistory[0].Up != 2048 || snap.RateHistory[0].Down != 4096 {
		t.Fatalf("unexpected overview rate_history: %+v", snap.RateHistory)
	}
}

func TestRateHistoryRingCapAndReset(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := NewTrafficCollector()
	c.nowFn = func() time.Time { return now }

	var up, down int64
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{UploadTotal: up, DownloadTotal: down})
	for i := 1; i <= 75; i++ {
		now = now.Add(time.Second)
		up += int64(i * 100)
		down += int64(i * 200)
		c.ProcessSnapshot(mihomo.ConnectionSnapshot{UploadTotal: up, DownloadTotal: down})
	}

	hist := c.RateHistory()
	if len(hist) != maxRateHistory {
		t.Fatalf("expected ring buffer capped at %d, got %d", maxRateHistory, len(hist))
	}
	if hist[0].Up != 1600 || hist[0].Down != 3200 {
		t.Fatalf("expected oldest sample 1600/3200, got %+v", hist[0])
	}
	if hist[len(hist)-1].Up != 7500 || hist[len(hist)-1].Down != 15000 {
		t.Fatalf("expected newest sample 7500/15000, got %+v", hist[len(hist)-1])
	}
	for i := 1; i < len(hist); i++ {
		if hist[i].T < hist[i-1].T {
			t.Fatalf("rate history not in chronological order at %d", i)
		}
	}

	now = now.Add(time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{UploadTotal: 0, DownloadTotal: 0})
	hist = c.RateHistory()
	last := hist[len(hist)-1]
	if last.Up != 0 || last.Down != 0 {
		t.Fatalf("expected 0/0 after negative delta reset, got %+v", last)
	}
}

func TestTrafficGraceTTLReconnectBaselineAndAttributionConsistency(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	c := NewTrafficCollector()
	c.nowFn = func() time.Time { return now }
	c.seenGraceTTL = 30 * time.Second
	c.SetIndex(map[string]map[string]int64{
		"vless-1": {"alice": 1},
	})

	const mb = int64(1024 * 1024)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "flaky-1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 10 * mb, Download: 0},
		},
	})
	_, _, _ = c.DrainPendingAll()

	now = now.Add(time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{Connections: nil})
	if ids := c.ActiveConnIDsByUser(1); len(ids) != 0 {
		t.Fatalf("expected absent connection excluded from ActiveConnIDsByUser, got %v", ids)
	}

	now = now.Add(time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "flaky-1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 10*mb + mb/10, Download: 0},
		},
	})
	uDeltas, iDeltas, daily := c.DrainPendingAll()
	wantDelta := mb / 10
	if uDeltas[1].Up != wantDelta || iDeltas["vless-1"].Up != wantDelta || daily.Up != wantDelta {
		t.Fatalf("expected only 0.1MB delta (%d), got user=%+v inb=%+v daily=%+v", wantDelta, uDeltas[1], iDeltas["vless-1"], daily)
	}

	c.MarkStreamConnected()
	now = now.Add(time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "preexisting-1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 100 * mb, Download: 0},
		},
	})
	if u, i, d := c.DrainPendingAll(); len(u) != 0 || len(i) != 0 || d.Up != 0 || d.Down != 0 {
		t.Fatalf("expected 0 billed on reconnect baseline frame, got u=%+v i=%+v d=%+v", u, i, d)
	}

	now = now.Add(time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "preexisting-1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 100*mb + mb/2, Download: 0},
			{ID: "brand-new-1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 2 * mb, Download: 0},
		},
	})
	uDeltas, _, _ = c.DrainPendingAll()
	if want := mb/2 + 2*mb; uDeltas[1].Up != want {
		t.Fatalf("expected 2.5MB after baseline frame (%d), got %d", want, uDeltas[1].Up)
	}

	now = now.Add(time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "unmatched-1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: ""}, Upload: 50 * mb, Download: 50 * mb},
		},
	})
	if u, i, d := c.DrainPendingAll(); len(u) != 0 || len(i) != 0 || d.Up != 0 || d.Down != 0 {
		t.Fatalf("expected unmatched traffic skipped consistently, got u=%+v i=%+v d=%+v", u, i, d)
	}

	now = now.Add(time.Second)
	bulk := make([]mihomo.Connection, 0, 2000)
	for idx := 0; idx < 2000; idx++ {
		bulk = append(bulk, mihomo.Connection{ID: fmt.Sprintf("closed-%d", idx), Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 1})
	}
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{Connections: bulk})
	now = now.Add(31 * time.Second)
	c.ProcessSnapshot(mihomo.ConnectionSnapshot{Connections: nil})
	if len(c.seen) != 0 {
		t.Fatalf("expected all expired seen entries evicted, got %d", len(c.seen))
	}
}

func TestResetUserTrafficPreservesPendingOnStoreError(t *testing.T) {
	ctx := context.Background()
	app, _, st, _, _ := newTestApp(t)

	u, err := app.CreateUserWithLimits(ctx, "pending-u", "", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const fiftyMB = int64(50 * 1024 * 1024)
	app.Collector().RestorePending(map[int64]store.TrafficDelta{
		u.ID: {Up: fiftyMB, Down: 0},
	})

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := app.ResetUserTraffic(canceledCtx, u.ID); err == nil {
		t.Fatal("expected ResetUserTraffic error on canceled context")
	}
	if err := app.FlushTraffic(ctx); err != nil {
		t.Fatalf("FlushTraffic after failed reset: %v", err)
	}
	got, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.TrafficUp != fiftyMB {
		t.Fatalf("expected %d pending bytes preserved after failed ResetUserTraffic, got %d", fiftyMB, got.TrafficUp)
	}

	app.Collector().RestorePending(map[int64]store.TrafficDelta{
		u.ID: {Up: fiftyMB, Down: 0},
	})
	if _, err := app.SetUserResetDay(ctx, u.ID, 1); err != nil {
		t.Fatal(err)
	}
	future := time.Now().UTC().AddDate(0, 2, 0)
	if _, err := app.enforceLimitsWithTime(canceledCtx, false, future); err == nil {
		t.Fatal("expected enforceLimitsWithTime error on canceled context")
	}
	if err := app.FlushTraffic(ctx); err != nil {
		t.Fatalf("FlushTraffic after failed monthly reset: %v", err)
	}
	got2, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got2.TrafficUp != 2*fiftyMB {
		t.Fatalf("expected %d bytes preserved after failed ApplyMonthlyResetBatch, got %d", 2*fiftyMB, got2.TrafficUp)
	}
}

func TestFlushTrafficAndStatusUnblockedWhileConfigLockHeld(t *testing.T) {
	ctx := context.Background()
	app, _, _, _, _ := newTestApp(t)

	u, err := app.CreateUserWithLimits(ctx, "lock-u", "", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	app.Collector().RestorePending(map[int64]store.TrafficDelta{
		u.ID: {Up: 1024, Down: 2048},
	})

	app.mu.Lock()
	done := make(chan error, 1)
	go func() {
		if err := app.FlushTraffic(ctx); err != nil {
			done <- err
			return
		}
		if _, err := app.SystemStatus(ctx); err != nil {
			done <- err
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		app.mu.Unlock()
		if err != nil {
			t.Fatalf("FlushTraffic/SystemStatus failed while a.mu held: %v", err)
		}
	case <-time.After(2 * time.Second):
		app.mu.Unlock()
		t.Fatal("FlushTraffic/SystemStatus blocked on a.mu")
	}
}

func TestTrafficStatsInboundDailyMonthlyAndRestore(t *testing.T) {
	ctx := context.Background()
	app, _, st, _, _ := newTestApp(t)

	snellProto, err := protocol.Get(protocol.TypeSnell)
	if err != nil {
		t.Fatal(err)
	}
	defJSON, err := snellProto.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	inb, err := app.CreateInbound(ctx, store.Inbound{
		Name:       "snell-stats",
		Protocol:   protocol.TypeSnell,
		Listen:     "0.0.0.0",
		Port:       44047,
		Enabled:    true,
		ConfigJSON: defJSON,
	})
	if err != nil {
		t.Fatal(err)
	}
	u, err := app.CreateUserWithLimits(ctx, "alice", "", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.ReplaceUserInbounds(ctx, u.ID, []int64{inb.ID}); err != nil {
		t.Fatal(err)
	}

	app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{
				ID:       "c-inb-1",
				Metadata: mihomo.ConnectionMetadata{InboundName: "snell-stats", InboundUser: ""},
				Upload:   150,
				Download: 450,
			},
		},
	})

	uMap, iMap, daily := app.Collector().DrainPendingAll()
	if uMap[u.ID].Up != 150 || iMap["snell-stats"].Down != 450 || daily.Up != 150 || daily.Down != 450 {
		t.Fatalf("unexpected drained pending: users=%+v inbounds=%+v daily=%+v", uMap, iMap, daily)
	}
	app.Collector().RestorePendingAll(uMap, iMap, daily)

	if err := app.FlushTraffic(ctx); err != nil {
		t.Fatalf("FlushTraffic: %v", err)
	}
	gotInb, err := app.GetInbound(ctx, inb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotInb.TrafficUp != 150 || gotInb.TrafficDown != 450 {
		t.Fatalf("expected inbound traffic {150,450}, got {%d,%d}", gotInb.TrafficUp, gotInb.TrafficDown)
	}

	if err := st.FlushTrafficBatch(ctx, nil, nil, "2026-01-01", store.TrafficDelta{Up: 10, Down: 20}); err != nil {
		t.Fatal(err)
	}
	if err := st.FlushTrafficBatch(ctx, nil, nil, "2026-01-02", store.TrafficDelta{Up: 30, Down: 40}); err != nil {
		t.Fatal(err)
	}
	if err := st.FlushTrafficBatch(ctx, nil, nil, "2026-01-02", store.TrafficDelta{Up: 5, Down: 5}); err != nil {
		t.Fatal(err)
	}
	day2, err := st.GetTrafficDaily(ctx, "2026-01-02")
	if err != nil || day2.Up != 35 || day2.Down != 45 {
		t.Fatalf("expected day2 {35,45}, got %+v err=%v", day2, err)
	}
	jan, err := st.GetTrafficMonthly(ctx, "2026-01")
	if err != nil || jan.Up != 45 || jan.Down != 65 {
		t.Fatalf("expected 2026-01 monthly {45,65}, got %+v err=%v", jan, err)
	}
}

func TestParseProcVmRSS(t *testing.T) {
	cases := []struct {
		name string
		data string
		want int64
	}{
		{
			name: "valid status output",
			data: "Name:\tmihomo\nVmPeak:\t123456 kB\nVmRSS:\t  45678 kB\nThreads:\t12\n",
			want: 45678 * 1024,
		},
		{
			name: "zero value",
			data: "VmRSS:\t0 kB\n",
			want: 0,
		},
		{
			name: "missing field",
			data: "Name:\tmihomo\nVmSize:\t99999 kB\n",
			want: 0,
		},
		{
			name: "invalid non-numeric value",
			data: "VmRSS:\tabc kB\n",
			want: 0,
		},
		{
			name: "negative value",
			data: "VmRSS:\t-10 kB\n",
			want: 0,
		},
		{
			name: "empty value",
			data: "VmRSS:\t\n",
			want: 0,
		},
		{
			name: "empty input",
			data: "",
			want: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseProcVmRSS([]byte(tc.data)); got != tc.want {
				t.Fatalf("parseProcVmRSS(%q) = %d, want %d", tc.name, got, tc.want)
			}
		})
	}
}
