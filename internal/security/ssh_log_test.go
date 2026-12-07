package security

import "testing"

func TestSSHFailureRequiresCompleteMessageAndTrustedSource(t *testing.T) {
	msg := "Failed password for deploy from 192.0.2.20 port 50123 ssh2"
	failure, ok := parseSSHJournal([]byte(`{"MESSAGE":"` + msg + `","_EXE":"/usr/lib/openssh/sshd-session","_UID":"0","_SYSTEMD_UNIT":"ssh.service"}`))
	if !ok || !failure.trusted || failure.ip != "192.0.2.20" || failure.user != "deploy" {
		t.Fatalf("valid journal event rejected: %+v", failure)
	}
	failure, ok = parseSSHSyslog("Dec  7 18:35:00 server sshd[1234]: " + msg)
	if !ok || failure.trusted {
		t.Fatalf("valid text record must remain audit-only: %+v", failure)
	}
	failure, ok = parseSSHJournal([]byte(`{"MESSAGE":"` + msg + `","SYSLOG_IDENTIFIER":"sshd","_EXE":"/usr/bin/logger","_UID":"0","_SYSTEMD_UNIT":"ssh.service"}`))
	if !ok || failure.trusted {
		t.Fatalf("unverified executable qualified for enforcement: %+v", failure)
	}
	for _, invalid := range []string{"unexpected prefix: " + msg, msg + " extra fields", "Invalid user deploy from 192.0.2.20 port 0"} {
		if _, ok := parseSSHMessage(invalid, true); ok {
			t.Fatalf("incomplete or ambiguous log entry accepted: %q", invalid)
		}
	}
}
