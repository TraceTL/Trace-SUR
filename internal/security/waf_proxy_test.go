package security

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"trace-panel/internal/storage"
)

func TestInlineWAFRealHTTPForwarding(t *testing.T) {
	if os.Getenv("TRACE_TEST_INLINE_HTTP") != "1" {
		t.Skip("requires permission to open isolated loopback HTTP sockets")
	}
	store, err := storage.NewEngine(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	engine := &Engine{store: store}
	var received atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		body, _ := io.ReadAll(r.Body)
		if r.Host != "site.test" || r.Header.Get("X-Forwarded-Proto") != "https" {
			http.Error(w, "unexpected forwarding headers", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(body)
	}))
	defer origin.Close()
	handler, err := engine.NewInlineWAF(&net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, []string{"site.test=" + origin.URL}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(handler)
	defer proxy.Close()
	call := func(scanner bool) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, proxy.URL+"/catalog", strings.NewReader("name=peach"))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "site.test"
		req.Header.Set("X-Trace-Client-Proto", "https")
		if scanner {
			req.Header.Set("User-Agent", scannerRules[0].kw)
		}
		res, err := proxy.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, string(data)
	}
	if status, body := call(true); status != http.StatusForbidden || received.Load() != 0 {
		t.Fatalf("denied request status=%d body=%q upstream calls=%d", status, body, received.Load())
	}
	if status, body := call(false); status != http.StatusOK || body != "name=peach" || received.Load() != 1 {
		t.Fatalf("allowed request status=%d body=%q upstream calls=%d", status, body, received.Load())
	}
}

func TestInlineWAFStopsRequestBeforeUpstream(t *testing.T) {
	store, err := storage.NewEngine(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	engine := &Engine{store: store}
	var upstreamHits int
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		w.WriteHeader(http.StatusNoContent)
	})
	guard := inlineWAFHandler(map[string]http.Handler{"site.test": upstream}, 128, engine.inspectInlineRequest)
	r := httptest.NewRequest(http.MethodGet, "/catalog", nil)
	r.Host = "site.test"
	r.Header.Set("User-Agent", scannerRules[0].kw)
	w := httptest.NewRecorder()
	guard.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || upstreamHits != 0 {
		t.Fatalf("blocked request reached upstream: status=%d, hits=%d", w.Code, upstreamHits)
	}
	items, _, err := store.ListSecurityEventsFiltered("", "", "", "", "", "request_blocked", 0, 0, 1, 50)
	if err != nil || len(items) != 1 || !items[0].RequestBlocked || items[0].AutoBanned {
		t.Fatalf("expected independent request-block audit: %+v, %v", items, err)
	}
	for _, tt := range []struct {
		body   string
		status int
	}{{"name=fruit", http.StatusNoContent}, {strings.Repeat("a", 129), http.StatusRequestEntityTooLarge}} {
		w = httptest.NewRecorder()
		r = httptest.NewRequest(http.MethodPost, "/catalog", strings.NewReader(tt.body))
		r.Host = "site.test"
		guard.ServeHTTP(w, r)
		if w.Code != tt.status {
			t.Fatalf("unexpected status: %d (want %d)", w.Code, tt.status)
		}
	}
	if upstreamHits != 1 {
		t.Fatalf("one permitted request should reach upstream, got %d", upstreamHits)
	}
}
