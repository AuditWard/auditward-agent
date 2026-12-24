// Package redact hides secrets in a command line before it leaves the host (design section 8). It follows the
// server's redact_command_line, which runs again on arrival, rewritten for RE2: Go has no look-behind, so a pattern
// captures the character before its match and puts it back.
package redact

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	Redacted       = "[redacted]"
	MaxCommandLine = 1000
	// scanLength is how much of a command line is read, so a token that crosses the cut is redacted whole first.
	scanLength = 4 * MaxCommandLine
)

const (
	sensitiveRoot = `(?:pass|pwd|secret|token|key|auth|credential)`
	sensitiveWord = `[\w.-]{0,64}` + sensitiveRoot + `[\w.-]{0,64}`
	quotedOrBare  = `(?:"[^"\n]{0,1000}"|'[^'\n]{0,1000}'|[^\s"'-][^\s"']{0,1000})`
	// A bare word such as aws_secret_access_key: one of its parts, split at _ . or -, is a sensitive word.
	bareWord = `(?:[A-Za-z0-9_][\w.-]{0,64}[_.-])?(?:pass|passwd|password|passphrase|pwd|secret|secrets|token|tokens|key|keys|` +
		`apikey|auth|credential|credentials)(?:[_.-][\w.-]{0,64})?`
)

var (
	privateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`)
	token      = regexp.MustCompile(`(^|[^A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255}` +
		`|gl(?:pat|ptt|dt|rt|cbt|oas)-[A-Za-z0-9_-]{20,255}|ATBB[A-Za-z0-9]{24,255}|(?:AKIA|ASIA)[A-Z0-9]{16}` +
		`|[rs]k_(?:live|test)_[A-Za-z0-9]{16,255}|whsec_[A-Za-z0-9]{20,255}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,255}` +
		`|xox[abposr]-[A-Za-z0-9-]{10,255}|hooks\.slack\.com/services/[A-Za-z0-9/]{1,255}|AIza[0-9A-Za-z_-]{35}` +
		`|SG\.[A-Za-z0-9_-]{16,255}\.[A-Za-z0-9_-]{16,255}|npm_[A-Za-z0-9]{36}` +
		`|eyJ[A-Za-z0-9_-]{8,1000}\.[A-Za-z0-9_-]{8,1000}\.[A-Za-z0-9_-]{8,1000})`)
	urlCredentials = regexp.MustCompile(`(://)[^:/\s@]{1,256}:[^@\s]{1,256}@`)
	authHeader     = regexp.MustCompile(`(?i)(\bauthorization\s{0,16}:\s{0,16}(?:(?:basic|bearer|token|digest)\s{1,16})?)[^\s"']{1,1000}`)
	jsonValue      = regexp.MustCompile(`(?i)("` + sensitiveWord + `"\s{0,16}:\s{0,16})(?:"[^"\n]{0,1000}"|[^\s,}\]]{1,1000})`)
	flagValue      = regexp.MustCompile(`(?i)(^|\s)(-{1,2}` + sensitiveWord + `(?:=|\s+))` + quotedOrBare)
	assignedValue  = regexp.MustCompile(`(?i)(^|[^\w.-])(` + sensitiveWord + `=)` + quotedOrBare)
	bearerValue    = regexp.MustCompile(`(?i)\b(bearer\s{1,16})[^\s"']{1,1000}`)
	userValue      = regexp.MustCompile(`(^|\s)(-u\s{0,16}|--user(?:=|\s{1,16}))[^\s:"']{1,256}:[^\s"']{1,256}`)
	headerValue    = regexp.MustCompile(`(?i)(^|[^\w-])([\w-]{0,64}` + sensitiveRoot + `[\w-]{0,64})(\s{0,16}:\s{0,16})[^\s"']{1,1000}`)
	bareValue      = regexp.MustCompile(`(?i)(^|\s)(` + bareWord + `\s{1,16})` + quotedOrBare)
	// Clients that take a password as a short flag; only the program's own arguments, up to a shell separator, count.
	passwordProgram = regexp.MustCompile(`(^|[^\w.-])(mysql|mariadb|mongo|mongosh|redis-cli|sshpass)([^\w.-][^;|&\n]*|$)`)
	passwordFlags   = map[string]*regexp.Regexp{
		"mysql":     shortFlag("p"),
		"mariadb":   shortFlag("p"),
		"mongo":     shortFlag("p"),
		"mongosh":   shortFlag("p"),
		"redis-cli": shortFlag("a"),
		"sshpass":   shortFlag("p"),
	}
	// No dot, so versions stay; both a letter and a digit, so plain words and padding stay. A run with a slash must
	// not start with one and needs both cases as well, so paths stay.
	randomRun = regexp.MustCompile(`[\w+/=-]{32,}`)
	letter    = regexp.MustCompile(`[A-Za-z]`)
	upper     = regexp.MustCompile(`[A-Z]`)
	lower     = regexp.MustCompile(`[a-z]`)
	digit     = regexp.MustCompile(`[0-9]`)
)

func shortFlag(letter string) *regexp.Regexp {
	return regexp.MustCompile(`(^|\s)(-` + letter + `\s{0,16})` + quotedOrBare)
}

// CommandLine redacts the first 4,000 characters of a command line and cuts the result to 1,000 characters.
func CommandLine(text string) string {
	text = strings.ToValidUTF8(cut(text, scanLength), "�")
	text = privateKey.ReplaceAllString(text, Redacted)
	text = token.ReplaceAllString(text, "${1}"+Redacted)
	text = urlCredentials.ReplaceAllString(text, "${1}"+Redacted+"@")
	for _, pattern := range []*regexp.Regexp{authHeader, jsonValue, bearerValue} {
		text = pattern.ReplaceAllString(text, "${1}"+Redacted)
	}
	for _, pattern := range []*regexp.Regexp{flagValue, assignedValue, userValue, bareValue} {
		text = pattern.ReplaceAllString(text, "${1}${2}"+Redacted)
	}
	text = headerValue.ReplaceAllStringFunc(text, headerArgument)
	text = passwordProgram.ReplaceAllStringFunc(text, programArguments)
	text = randomRun.ReplaceAllStringFunc(text, randomArgument)
	return cut(text, MaxCommandLine)
}

// headerArgument leaves Authorization headers to authHeader, which keeps their scheme word.
func headerArgument(found string) string {
	parts := headerValue.FindStringSubmatch(found)
	if strings.HasSuffix(strings.ToLower(parts[2]), "authorization") {
		return found
	}
	return parts[1] + parts[2] + parts[3] + Redacted
}

func randomArgument(run string) string {
	if !letter.MatchString(run) || !digit.MatchString(run) {
		return run
	}
	if strings.Contains(run, "/") && (strings.HasPrefix(run, "/") || !upper.MatchString(run) || !lower.MatchString(run)) {
		return run
	}
	return Redacted
}

func programArguments(found string) string {
	parts := passwordProgram.FindStringSubmatch(found)
	return parts[1] + parts[2] + passwordFlags[parts[2]].ReplaceAllString(parts[3], "${1}${2}"+Redacted)
}

// cut keeps the first limit characters (not bytes), as the server counts them.
func cut(text string, limit int) string {
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	runes := 0
	for index := range text {
		if runes == limit {
			return text[:index]
		}
		runes++
	}
	return text
}
