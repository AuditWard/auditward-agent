package inventory

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// The server's column and field caps, counted in characters as Python counts them.
const (
	HostnameLength     = 255
	DistributionLength = 64
	ReleaseLength      = 64
	KernelLength       = 128
	ArchitectureLength = 32
	PackageTextLength  = 255
	MaxPackages        = 20000
)

// Clean drops invalid UTF-8 and control characters, trims spaces and cuts the text to limit characters.
func Clean(text string, limit int) string {
	kept := strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return -1
		}
		return r
	}, text))
	if utf8.RuneCountInString(kept) <= limit {
		return kept
	}
	return strings.TrimSpace(string([]rune(kept)[:limit]))
}

func fits(text string, limit int) bool {
	if text == "" || !utf8.ValidString(text) || utf8.RuneCountInString(text) > limit || strings.TrimSpace(text) != text {
		return false
	}
	return !strings.ContainsFunc(text, unicode.IsControl)
}

func (p Package) fits() bool {
	return fits(p.Name, PackageTextLength) && fits(p.Version, PackageTextLength) &&
		fits(p.Source, PackageTextLength) && fits(p.Architecture, ArchitectureLength)
}
