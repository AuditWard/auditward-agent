package redact

import (
	"path"
	"regexp"
	"strings"
)

var (
	sensitiveFlag       = regexp.MustCompile(`(?i)^-{1,2}` + sensitiveWord + `$`)
	sensitiveAssignment = regexp.MustCompile(`(?i)^(` + sensitiveWord + `=)`)
	sensitiveBare       = regexp.MustCompile(`(?i)^` + bareWord + `$`)
	userAssignment      = regexp.MustCompile(`^(--user=|-u)[^:]*:`)
	shortPasswordFlags  = map[string]string{
		"mysql": "-p", "mariadb": "-p", "mongo": "-p", "mongosh": "-p", "redis-cli": "-a", "sshpass": "-p",
	}
)

// Arguments redacts a command line argument by argument, where the boundaries are still known, then joins them and
// runs CommandLine on the result. After a sensitive flag, a bare sensitive word, a user flag with a user:password or
// a password client's short flag, the whole next argument goes, whatever it holds; after a sensitive name and "=",
// the whole rest of the argument goes.
func Arguments(args []string) string {
	kept := make([]string, len(args))
	clientFlag := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		kept[i] = arg
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		hidesNext := false
		switch {
		case sensitiveFlag.MatchString(arg):
			hidesNext = true
		case sensitiveAssignment.MatchString(arg):
			kept[i] = sensitiveAssignment.FindString(arg) + Redacted
		case arg == "-u" || arg == "--user":
			hidesNext = strings.Contains(next, ":")
		case userAssignment.MatchString(arg):
			kept[i] = userAssignment.FindStringSubmatch(arg)[1] + Redacted
		case clientFlag != "" && arg == clientFlag:
			hidesNext = true
		case clientFlag != "" && strings.HasPrefix(arg, clientFlag):
			kept[i] = clientFlag + Redacted
		case sensitiveBare.MatchString(arg):
			hidesNext = !strings.HasPrefix(next, "-")
		}
		if flag, ok := shortPasswordFlags[path.Base(arg)]; ok {
			clientFlag = flag
		}
		if hidesNext && i+1 < len(args) {
			i++
			kept[i] = Redacted
		}
	}
	return CommandLine(strings.Join(kept, " "))
}
