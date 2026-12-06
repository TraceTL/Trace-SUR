package updater

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestCleanExecutablePathStripsBakAndDeleted(t *testing.T) {
	cases := map[string]string{
		"/opt/trace/trace":                 "/opt/trace/trace",
		"/opt/trace/trace.bak":             "/opt/trace/trace",
		"/opt/trace/trace.bak (deleted)":   "/opt/trace/trace",
		"/opt/trace/trace.bak.bak":         "/opt/trace/trace",
		"/opt/trace/trace.new.12345":       "/opt/trace/trace",
		"/opt/trace/trace.old (deleted)":   "/opt/trace/trace",
	}
	for in, want := range cases {
		if got := cleanExecutablePath(in); got != want {
			t.Fatalf("cleanExecutablePath(%q) = %q, want %q", in, got, want)
		}
	}
}

type stalledReadCloser struct {
	blockCh chan struct{}
}

func (s *stalledReadCloser) Read(_ []byte) (int, error) {
	<-s.blockCh
	return 0, io.EOF
}

func (s *stalledReadCloser) Close() error {
	select {
	case <-s.blockCh:
	default:
		close(s.blockCh)
	}
	return nil
}

func TestReadWithStallTimeout(t *testing.T) {
	// 1. Normal stream succeeds and reports progress
	var lastBytes int64
	data, err := readWithStallTimeout(context.Background(), io.NopCloser(strings.NewReader("hello-trace-update")), 1024, time.Second, func(n int64) {
		lastBytes = n
	})
	if err != nil || string(data) != "hello-trace-update" || lastBytes != 18 {
		t.Fatalf("normal read failed: data=%q lastBytes=%d err=%v", string(data), lastBytes, err)
	}

	// 2. Stalled TCP stream aborts cleanly within stallTimeout instead of hanging
	stalled := &stalledReadCloser{blockCh: make(chan struct{})}
	start := time.Now()
	_, err = readWithStallTimeout(context.Background(), stalled, 1024, 180*time.Millisecond, nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected stall timeout error, got nil")
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("stall timeout took too long: %v", elapsed)
	}
}
