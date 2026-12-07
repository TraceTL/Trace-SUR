package baota

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"trace-panel/internal/model"
)

const DefaultDataDir = "/opt/trace/data"

var ledgerMu sync.Mutex

func ledgerPath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = DefaultDataDir
	}
	return filepath.Join(dataDir, "system_changes.json")
}

// LoadLedger reads the persisted system change ledger (returns empty ledger if absent).
func LoadLedger(dataDir string) model.SystemChangeLedger {
	ledgerMu.Lock()
	defer ledgerMu.Unlock()
	return loadLedgerLocked(dataDir)
}

func loadLedgerLocked(dataDir string) model.SystemChangeLedger {
	var l model.SystemChangeLedger
	raw, err := os.ReadFile(ledgerPath(dataDir))
	if err != nil {
		return l
	}
	_ = json.Unmarshal(raw, &l)
	return l
}

func saveLedgerLocked(dataDir string, l model.SystemChangeLedger) {
	p := ledgerPath(dataDir)
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(p, b, 0600)
}

// RecordFirewallPort records a firewall port rule newly opened by Trace (e.g. "firewalld:9098/tcp" or "ufw:9098/tcp").
func RecordFirewallPort(dataDir, entry string) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return
	}
	ledgerMu.Lock()
	defer ledgerMu.Unlock()
	l := loadLedgerLocked(dataDir)
	for _, existing := range l.OpenedFirewallPorts {
		if existing == entry {
			return
		}
	}
	l.OpenedFirewallPorts = append(l.OpenedFirewallPorts, entry)
	saveLedgerLocked(dataDir, l)
}

// RecordWebConf records an independent 00_trace_*.conf file created by Trace.
func RecordWebConf(dataDir, filePath string) {
	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		return
	}
	ledgerMu.Lock()
	defer ledgerMu.Unlock()
	l := loadLedgerLocked(dataDir)
	for _, existing := range l.WebConfFiles {
		if existing == filePath {
			return
		}
	}
	l.WebConfFiles = append(l.WebConfFiles, filePath)
	saveLedgerLocked(dataDir, l)
}

// UnrecordWebConf removes a 00_trace_*.conf file from the change ledger once deleted.
func UnrecordWebConf(dataDir, filePath string) {
	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		return
	}
	ledgerMu.Lock()
	defer ledgerMu.Unlock()
	l := loadLedgerLocked(dataDir)
	out := make([]string, 0, len(l.WebConfFiles))
	for _, existing := range l.WebConfFiles {
		if existing != filePath {
			out = append(out, existing)
		}
	}
	l.WebConfFiles = out
	saveLedgerLocked(dataDir, l)
}

// RecordPrevSynCookies captures the host's pre-Trace tcp_syncookies value once so uninstall can restore it.
func RecordPrevSynCookies(dataDir, prevVal string) {
	prevVal = strings.TrimSpace(prevVal)
	if prevVal == "" {
		return
	}
	ledgerMu.Lock()
	defer ledgerMu.Unlock()
	l := loadLedgerLocked(dataDir)
	if l.PrevTCPSynCookies != "" {
		return
	}
	l.PrevTCPSynCookies = prevVal
	saveLedgerLocked(dataDir, l)
}
