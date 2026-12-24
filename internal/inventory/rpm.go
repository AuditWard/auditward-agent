package inventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	RpmQueryFormat = "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"
	rpmFields      = 6
	rpmNone        = "(none)"
	rpmOutputBytes = 64 << 20
	rpmTimeout     = 2 * time.Minute
)

var (
	ErrNoRpm             = errors.New("rpm is not installed")
	errRpmOutputTooLarge = errors.New("rpm printed more than the agent reads")
)

// ParseRpmQuery lists the packages in the output of rpm -qa --queryformat RpmQueryFormat.
func ParseRpmQuery(data []byte) []Package {
	var packages []Package
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != rpmFields {
			continue
		}
		for i, field := range fields {
			fields[i] = rpmValue(field)
		}
		name, epoch, version, release, architecture, sourceRpm := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]
		found := Package{
			Name:         name,
			Version:      rpmVersion(epoch, version, release),
			Source:       rpmSource(sourceRpm, name),
			Architecture: architecture,
		}
		if found.fits() {
			packages = append(packages, found)
		}
	}
	return packages
}

func rpmValue(field string) string {
	field = strings.TrimSpace(field)
	if field == rpmNone {
		return ""
	}
	return field
}

func rpmVersion(epoch string, version string, release string) string {
	if version == "" {
		return ""
	}
	full := version
	if release != "" {
		full += "-" + release
	}
	if epoch != "" {
		full = epoch + ":" + full
	}
	return full
}

// SOURCERPM names the source package file ("openssl-3.0.7-27.el9.src.rpm"); advisories key on its name ("openssl").
func rpmSource(sourceRpm string, name string) string {
	base, ok := strings.CutSuffix(sourceRpm, ".src.rpm")
	if !ok {
		base, ok = strings.CutSuffix(sourceRpm, ".nosrc.rpm")
	}
	if !ok {
		return name
	}
	for range 2 {
		cut := strings.LastIndexByte(base, '-')
		if cut < 1 {
			return name
		}
		base = base[:cut]
	}
	return base
}

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.limit {
		return 0, errRpmOutputTooLarge
	}
	return b.Buffer.Write(p)
}

// RpmPaths are the places rpm is taken from, in order. The PATH is never searched, so a directory on it cannot slip
// another program in.
func RpmPaths() []string {
	return []string{"/usr/bin/rpm", "/bin/rpm"}
}

// QueryRpm runs rpm -qa; rpm is the only program the agent runs. It answers ErrNoRpm when rpm is at none of RpmPaths.
func QueryRpm(ctx context.Context) ([]byte, error) {
	return QueryRpmFrom(ctx, RpmPaths())
}

// QueryRpmFrom runs the first of the given rpm paths that is a regular file.
func QueryRpmFrom(ctx context.Context, candidates []string) ([]byte, error) {
	return queryRpm(ctx, candidates, RpmQueryFormat)
}

func queryRpm(ctx context.Context, candidates []string, format string) ([]byte, error) {
	path := ""
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			path = candidate
			break
		}
	}
	if path == "" {
		return nil, ErrNoRpm
	}
	ctx, cancel := context.WithTimeout(ctx, rpmTimeout)
	defer cancel()
	output := &boundedBuffer{limit: rpmOutputBytes}
	command := exec.CommandContext(ctx, path, "-qa", "--queryformat", format)
	command.Env = append(os.Environ(), "LC_ALL=C")
	command.Stdout = output
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("running rpm -qa: %w", err)
	}
	return output.Bytes(), nil
}
