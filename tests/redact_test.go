package tests

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/AuditWard/auditward-agent/internal/redact"
)

// The token shapes are built from parts, so no complete fake secret sits in the source for scanners to flag.
var (
	fakeAWSKeyID    = "AKIA" + "IOSFODNN7EXAMPLE"
	fakeGitHubToken = "ghp" + "_" + strings.Repeat("a1", 18)
	fakeStripeKey   = "sk" + "_live_" + strings.Repeat("Ab3", 8)
	fakePrivateKey  = "-----BEGIN RSA " + "PRIVATE KEY-----MIIabc-----END RSA " + "PRIVATE KEY-----"
)

// AC-agent-temp-exec-rule-1
func TestRedactionHidesSecretsAndKeepsTheRest(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"flag value after a space", "app --password hunter2 --port 80", "app --password [redacted] --port 80"},
		{"flag value after equals", "app --db-password=s3cr3t -v", "app --db-password=[redacted] -v"},
		{"quoted flag value", `app --api-token "two words" next`, "app --api-token [redacted] next"},
		{"single dash flag", "tool -secret abc go", "tool -secret [redacted] go"},
		{"assignment", "PGPASSWORD=hunter2 psql -h db", "PGPASSWORD=[redacted] psql -h db"},
		{"url credentials", "curl https://admin:hunter2@example.com/x", "curl https://[redacted]@example.com/x"},
		{"aws key id", "echo " + fakeAWSKeyID + " done", "echo [redacted] done"},
		{"github token", "deploy " + fakeGitHubToken, "deploy [redacted]"},
		{"stripe key", "charge " + fakeStripeKey + " now", "charge [redacted] now"},
		{"authorization header", `curl -H "Authorization: Bearer abc.def" x`, `curl -H "Authorization: Bearer [redacted]" x`},
		{"bearer word", "wget --header=X bearer abc.def", "wget --header=X bearer [redacted]"},
		{"json key", `app --config {"api_key": "abc"}`, `app --config {"api_key": [redacted]}`},
		{"mysql short password", "mysql -u app -phunter2 shop", "mysql -u app -p[redacted] shop"},
		{"redis-cli password", "redis-cli -a s3cret ping", "redis-cli -a [redacted] ping"},
		{"sshpass password", "/usr/bin/sshpass -p hunter2 ssh host", "/usr/bin/sshpass -p [redacted] ssh host"},
		{"short flag of another program", "grep -p pattern file", "grep -p pattern file"},
		{"random run", "worker 0123456789abcdef0123456789abcdef", "worker [redacted]"},
		{"private key", "echo " + fakePrivateKey + " x", "echo [redacted] x"},
		{"plain command", "/usr/bin/python3 /opt/app/manage.py runserver 0.0.0.0:8000 --verbosity 2",
			"/usr/bin/python3 /opt/app/manage.py runserver 0.0.0.0:8000 --verbosity 2"},
		{"long word without digits", "echo " + strings.Repeat("a", 40), "echo " + strings.Repeat("a", 40)},
		{"version and path", "/opt/tool-1.2.3/bin/tool --config /etc/tool.yaml", "/opt/tool-1.2.3/bin/tool --config /etc/tool.yaml"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := redact.CommandLine(c.in); got != c.want {
				t.Errorf("CommandLine(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

// AC-agent-temp-exec-rule-2
func TestRedactionCutsTo1000CharactersAfterRedacting(t *testing.T) {
	long := "run " + strings.Repeat("a ", 600)
	if got := redact.CommandLine(long); utf8.RuneCountInString(got) != redact.MaxCommandLine || got != long[:redact.MaxCommandLine] {
		t.Errorf("cut to %d characters, want the first %d", utf8.RuneCountInString(got), redact.MaxCommandLine)
	}
	wide := strings.Repeat("é", 1200)
	if got := redact.CommandLine(wide); utf8.RuneCountInString(got) != redact.MaxCommandLine || !utf8.ValidString(got) {
		t.Errorf("cut a wide line to %d characters (valid %v), want %d", utf8.RuneCountInString(got), utf8.ValidString(got), redact.MaxCommandLine)
	}
	crossing := strings.Repeat("x ", 495) + "--password supersecretvalue"
	got := redact.CommandLine(crossing)
	if strings.Contains(got, "supers") || utf8.RuneCountInString(got) > redact.MaxCommandLine {
		t.Errorf("a secret crossing the cut left %q at the end", got[len(got)-40:])
	}
}
