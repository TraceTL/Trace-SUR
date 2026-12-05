package collector

import (
	"bufio"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"trace-panel/internal/model"
	"trace-panel/internal/storage"
)

type Manager struct {
	store   *storage.Engine
	parser  *Parser
	onEntry func(*model.LogEntry)
	mu      sync.Mutex
	workers map[string]*siteTailer
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

type siteTailer struct {
	site   model.Site
	stopCh chan struct{}
}

func NewManager(store *storage.Engine, parser *Parser, onEntry ...func(*model.LogEntry)) *Manager {
	var hook func(*model.LogEntry)
	if len(onEntry) > 0 {
		hook = onEntry[0]
	}
	return &Manager{
		store:   store,
		parser:  parser,
		onEntry: hook,
		workers: make(map[string]*siteTailer),
		stopCh:  make(chan struct{}),
	}
}

func (m *Manager) Start() {
	m.SyncSites()
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-m.stopCh:
				return
			case <-ticker.C:
				m.SyncSites()
			}
		}
	}()
}

func (m *Manager) Stop() {
	close(m.stopCh)
	m.mu.Lock()
	for id, w := range m.workers {
		close(w.stopCh)
		delete(m.workers, id)
	}
	m.mu.Unlock()
	m.wg.Wait()
}

// SyncSites reconciles running tailer goroutines with the configured Site list in storage.
func (m *Manager) SyncSites() {
	sites, err := m.store.ListSites()
	if err != nil {
		return
	}

	activeMap := make(map[string]model.Site)
	for _, s := range sites {
		if s.Enabled && s.AccessLogPath != "" && s.NodeID == "local" {
			activeMap[s.ID] = s
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Stop removed, disabled, or path-changed workers
	for id, w := range m.workers {
		s, keep := activeMap[id]
		if !keep || s.AccessLogPath != w.site.AccessLogPath {
			close(w.stopCh)
			delete(m.workers, id)
		} else {
			// Update hot site config (e.g. CustomFilter changes)
			w.site = s
		}
	}

	// Launch new workers
	for id, s := range activeMap {
		if _, running := m.workers[id]; !running {
			w := &siteTailer{
				site:   s,
				stopCh: make(chan struct{}),
			}
			m.workers[id] = w
			m.wg.Add(1)
			go m.runSiteTailer(w)
		}
	}
}

func (m *Manager) runSiteTailer(w *siteTailer) {
	defer m.wg.Done()

	siteID := w.site.ID
	logPath := w.site.AccessLogPath

	var file *os.File
	var reader *bufio.Reader
	var curInode string
	var offset int64
	var partialLine string

	savedInode, savedOffset, hasCP := m.store.GetCheckpoint(siteID, logPath)
	if hasCP {
		curInode = savedInode
		offset = savedOffset
	}

	closeFile := func() {
		if file != nil {
			m.store.SaveCheckpoint(siteID, logPath, curInode, offset)
			_ = file.Close()
			file = nil
			reader = nil
		}
	}
	defer closeFile()

	pollTicker := time.NewTicker(500 * time.Millisecond)
	cpTicker := time.NewTicker(5 * time.Second)
	defer pollTicker.Stop()
	defer cpTicker.Stop()

	for {
		select {
		case <-w.stopCh:
			return
		case <-m.stopCh:
			return
		case <-cpTicker.C:
			if file != nil {
				m.store.SaveCheckpoint(siteID, logPath, curInode, offset)
			}
		case <-pollTicker.C:
			fi, err := os.Stat(logPath)
			if err != nil {
				closeFile()
				continue
			}
			ident := getFileIdentity(fi)
			size := fi.Size()

			if file == nil {
				f, openErr := os.Open(logPath)
				if openErr != nil {
					continue
				}
				file = f
				if hasCP && curInode == ident && offset <= size {
					_, _ = file.Seek(offset, io.SeekStart)
				} else if !hasCP {
					// First attach: read up to last 8MB of recent traffic for instant onboarding without stalling on huge logs
					const bootstrapWindow = 8 * 1024 * 1024
					if size > bootstrapWindow {
						offset = size - bootstrapWindow
						_, _ = file.Seek(offset, io.SeekStart)
						// Discard partial leading line
						tmpR := bufio.NewReaderSize(file, 65536)
						discarded, _ := tmpR.ReadString('\n')
						offset += int64(len(discarded))
						_, _ = file.Seek(offset, io.SeekStart)
					} else {
						offset = 0
						_, _ = file.Seek(0, io.SeekStart)
					}
					curInode = ident
					hasCP = true
				} else {
					// File rotated or truncated while closed
					offset = 0
					curInode = ident
					_, _ = file.Seek(0, io.SeekStart)
				}
				reader = bufio.NewReaderSize(file, 65536)
			} else {
				// Detect logrotate rename/create or copytruncate
				if ident != curInode || size < offset {
					log.Printf("[tailer] detected log rotation on %s (site=%s)", logPath, siteID)
					closeFile()
					curInode = ident
					offset = 0
					partialLine = ""
					continue
				}
			}

			// Drain all currently available lines
			settings := m.store.GetSettings()
			m.mu.Lock()
			latestSite := w.site
			m.mu.Unlock()

			rule := settings.GlobalFilter
			if latestSite.UseCustomFilter && latestSite.CustomFilter != nil {
				rule = *latestSite.CustomFilter
			}
			defaultHost := latestSite.Name
			if len(latestSite.Domains) > 0 {
				defaultHost = latestSite.Domains[0]
			}

			linesRead := 0
			for linesRead < 10000 {
				chunk, readErr := reader.ReadString('\n')
				if len(chunk) > 0 {
					offset += int64(len(chunk))
					if strings.HasSuffix(chunk, "\n") {
						fullLine := partialLine + chunk
						partialLine = ""
						if ent, ok := m.parser.ParseAccessLine(latestSite.NodeID, siteID, defaultHost, fullLine, rule, settings.TrustedCDN); ok {
							if m.onEntry != nil {
								m.onEntry(ent)
							}
							m.store.Ingest(ent)
						}
						linesRead++
					} else {
						partialLine += chunk
					}
				}
				if readErr != nil {
					break
				}
			}
		}
	}
}

// ReadRecentErrorLogs reads the tail of an Nginx error.log file and filters by level and keyword.
func ReadRecentErrorLogs(errorLogPath, level, keyword string, limit int) ([]model.ErrorLogLine, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	if errorLogPath == "" {
		return []model.ErrorLogLine{}, nil
	}
	f, err := os.Open(errorLogPath)
	if err != nil {
		return []model.ErrorLogLine{}, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return []model.ErrorLogLine{}, err
	}
	const tailWindow = 2 * 1024 * 1024 // Read last 2MB
	startPos := int64(0)
	if fi.Size() > tailWindow {
		startPos = fi.Size() - tailWindow
	}
	_, _ = f.Seek(startPos, io.SeekStart)

	scanner := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 512*1024)

	if startPos > 0 {
		scanner.Scan() // Skip partial first line
	}

	var parsed []*model.ErrorLogLine
	kwLower := strings.ToLower(strings.TrimSpace(keyword))
	lvlLower := strings.ToLower(strings.TrimSpace(level))

	for scanner.Scan() {
		item := ParseErrorLogLine(scanner.Text())
		if item == nil {
			continue
		}
		if lvlLower != "" && lvlLower != "all" && item.Level != lvlLower {
			continue
		}
		if kwLower != "" && !strings.Contains(strings.ToLower(item.Raw), kwLower) {
			continue
		}
		parsed = append(parsed, item)
	}

	// Reverse so newest error appears first
	out := make([]model.ErrorLogLine, 0, limit)
	for i := len(parsed) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, *parsed[i])
	}
	return out, nil
}
