package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"

	"github.com/AuditWard/auditward-agent/internal/admins"
)

const (
	// AdminHistoryFile holds which accounts used admin rights and when, in the state directory. It never leaves the host.
	AdminHistoryFile = "admin-history"
	// MaxAdminHistoryBytes is more than admins.MaxUses entries take.
	MaxAdminHistoryBytes = 1 << 20
	adminHistoryVersion  = 1
)

type adminHistoryContent struct {
	Version int `json:"version"`
	admins.History
}

// AdminFile keeps the admin history in a file, replaced whole at each save. A file that is missing, damaged or not the
// agent's own gives no history, and the watching starts over.
type AdminFile struct {
	Path string
	Log  *slog.Logger
}

func (f *AdminFile) Load() (admins.History, bool) {
	history, err := f.load()
	if errors.Is(err, fs.ErrNotExist) {
		return admins.History{}, false
	}
	if err != nil {
		f.Log.Warn("The admin history on disk is not usable, so the agent starts watching for admin use again",
			"file", f.Path, "error", err)
		return admins.History{}, false
	}
	return history, true
}

func (f *AdminFile) load() (admins.History, error) {
	data, err := readStateFile(f.Path, MaxAdminHistoryBytes)
	if err != nil {
		return admins.History{}, err
	}
	var content adminHistoryContent
	if err := json.Unmarshal(data, &content); err != nil {
		return admins.History{}, err
	}
	switch {
	case content.Version != adminHistoryVersion:
		return admins.History{}, fmt.Errorf("unknown version %d", content.Version)
	case content.Since.IsZero() || content.Seen.IsZero():
		return admins.History{}, errors.New("no start time")
	case len(content.Uses) > admins.MaxUses:
		return admins.History{}, fmt.Errorf("more than %d accounts", admins.MaxUses)
	}
	return content.History, nil
}

func (f *AdminFile) Save(history admins.History) {
	history.Uses = slices.Concat([]admins.Use{}, history.Uses)
	data, err := json.Marshal(adminHistoryContent{Version: adminHistoryVersion, History: history})
	if err == nil {
		err = replaceFile(f.Path, data)
	}
	if err != nil {
		f.Log.Warn("Could not save the admin history, so a restart forgets which accounts used admin rights",
			"file", f.Path, "error", err)
	}
}
