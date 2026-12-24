package inventory

import "strings"

const defaultDistribution = "linux"

type OsRelease struct {
	ID        string
	VersionID string
}

// ParseOsRelease reads ID and VERSION_ID as os-release(5) defines them; ID defaults to "linux".
func ParseOsRelease(data []byte) OsRelease {
	values := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if ok {
			values[strings.TrimSpace(key)] = unquote(strings.TrimSpace(value))
		}
	}
	release := OsRelease{ID: Clean(values["ID"], DistributionLength), VersionID: Clean(values["VERSION_ID"], ReleaseLength)}
	if release.ID == "" {
		release.ID = defaultDistribution
	}
	return release
}

func unquote(value string) string {
	if len(value) < 2 {
		return value
	}
	quote := value[0]
	if (quote != '"' && quote != '\'') || value[len(value)-1] != quote {
		return value
	}
	inner := value[1 : len(value)-1]
	if quote == '\'' {
		return inner
	}
	var out strings.Builder
	escaped := false
	for _, r := range inner {
		if r == '\\' && !escaped {
			escaped = true
			continue
		}
		escaped = false
		out.WriteRune(r)
	}
	return out.String()
}
