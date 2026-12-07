package storage

import (
	"testing"
	"time"

	"trace-panel/internal/model"
)

func TestLegacyApacheSiteMergePreservesHistory(t *testing.T) {
	store, err := NewEngine(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, site := range []model.Site{
		{ID: "site_main", Source: "auto_apache", Name: "example.test", Domains: []string{"example.test"}},
		{ID: "site_ssl", Source: "auto_apache", Name: "SSL.example.test", SSL: true},
		{ID: "site_distinct", Source: "auto_apache", Name: "ssl.other.test", SSL: true},
	} {
		if err := store.SaveSite(site); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	store.flushBatch([]*model.LogEntry{
		{NodeID: "local", SiteID: "site_main", Timestamp: now, RemoteIP: "192.0.2.10", URI: "/", Status: 200},
		{NodeID: "local", SiteID: "site_ssl", Timestamp: now, RemoteIP: "192.0.2.10", URI: "/", Status: 200},
		{NodeID: "local", SiteID: "site_ssl", Timestamp: now, RemoteIP: "127.0.0.2", URI: "/", Status: 200, UserAgent: "TraceHealthMonitor"},
	})
	store.NormalizeLegacySSLSites()
	store.NormalizeLegacySSLSites()
	if site, ok := store.GetSite("site_main"); !ok || !site.SSL {
		t.Fatalf("merged HTTPS site missing: %+v", site)
	}
	if site, ok := store.GetSite("site_distinct"); !ok || site.Name != "ssl.other.test" {
		t.Fatalf("legitimate ssl subdomain changed: %+v", site)
	}
	if _, ok := store.GetSite("site_ssl"); ok {
		t.Fatal("duplicate site remains visible")
	}
	for showLocal, want := range map[bool]int64{false: 2, true: 3} {
		logs, count, err := store.QueryRawLogs(model.LogQueryFilter{SiteID: "site_main", StartTime: now - 60, EndTime: now + 60, ShowLocal: showLocal})
		if err != nil || count != want || int64(len(logs)) != want {
			t.Fatalf("showLocal=%v: got %d logs and count %d, want %d (%v)", showLocal, len(logs), count, want, err)
		}
	}
	rows := store.GetTopURIs("local", "site_main", now-60, now+60, "", "", 10)
	if len(rows) != 1 || rows[0].Requests != 2 {
		t.Fatalf("merged URI totals lost a listener's history: %+v", rows)
	}
}
