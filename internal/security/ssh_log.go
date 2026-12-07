package security

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type sshFailure struct {
	user    string
	ip      string
	trusted bool
}

// Only these complete OpenSSH messages carry an unambiguous peer and port.
var sshFailurePatterns = []*regexp.Regexp{
	regexp.MustCompile(`^Failed password for (?:invalid user )?([^[:space:][:cntrl:]]+) from ([0-9A-Fa-f:.]+) port ([0-9]+) ssh2(?: \[preauth\])?$`),
	regexp.MustCompile(`^Invalid user ([^[:space:][:cntrl:]]+) from ([0-9A-Fa-f:.]+) port ([0-9]+)(?: \[preauth\])?$`),
}

var sshSyslog = regexp.MustCompile(`^(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9:]{8}|[0-9]{4}-[0-9]{2}-[0-9]{2}T\S+) )\S+ (?:sshd|sshd-session|sshd-auth)\[[0-9]+\]: (.+)$`)

func parseSSHMessage(message string, trusted bool) (sshFailure, bool) {
	for _, re := range sshFailurePatterns {
		m := re.FindStringSubmatch(message)
		if m == nil {
			continue
		}
		ip, err := netip.ParseAddr(m[2])
		port, portErr := strconv.ParseUint(m[3], 10, 16)
		if err != nil || portErr != nil || port == 0 || ip.IsUnspecified() || ip.IsMulticast() {
			break
		}
		return sshFailure{user: m[1], ip: ip.Unmap().String(), trusted: trusted}, true
	}
	return sshFailure{}, false
}

func parseSSHSyslog(line string) (sshFailure, bool) {
	m := sshSyslog.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	if m == nil {
		return sshFailure{}, false
	}
	// Classic syslog retains the sender's text tag but loses the trusted journal credentials.
	return parseSSHMessage(m[1], false)
}

func parseSSHJournal(line []byte) (sshFailure, bool) {
	var entry struct {
		Message string `json:"MESSAGE"`
		Exe     string `json:"_EXE"`
		UID     string `json:"_UID"`
		Unit    string `json:"_SYSTEMD_UNIT"`
	}
	if json.Unmarshal(line, &entry) != nil || (entry.Unit != "ssh.service" && entry.Unit != "sshd.service" && entry.Unit != "ssh@.service" && !strings.HasPrefix(entry.Unit, "ssh@") && !strings.HasPrefix(entry.Unit, "sshd@")) {
		return sshFailure{}, false
	}
	switch filepath.Base(entry.Exe) {
	case "sshd", "sshd-session", "sshd-auth":
		return parseSSHMessage(entry.Message, entry.UID == "0" && strings.HasPrefix(entry.Exe, "/"))
	default:
		return parseSSHMessage(entry.Message, false)
	}
}
