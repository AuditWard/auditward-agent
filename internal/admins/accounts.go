// Package admins counts who can administer the host, from its account files and the programs sudo and its kin start.
package admins

import (
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	// FirstPersonUID is where distributions start numbering the accounts of people; the ones below run services.
	FirstPersonUID = 1000
	// MaxAccountFileBytes is how much of /etc/passwd and of /etc/group the agent reads.
	MaxAccountFileBytes = 4 << 20
	passwdFields        = 7
	groupFields         = 4
	rootName            = "root"
)

var (
	// The groups whose members the distributions and Google Cloud give all of sudo.
	adminGroups = []string{"sudo", "wheel", "google-sudoers"}
	noLogin     = []string{"nologin", "false", "sync", "halt", "shutdown", "git-shell"}
	errNoRoot   = errors.New("the account file names no accounts")
)

type account struct {
	name  string
	group string
	login bool
}

// accounts is the host's own account files: every account by uid, and the uids of people with admin rights.
type accounts struct {
	byUID  map[uint32]account
	admins map[uint32]bool
	// extraRoots counts the accounts besides root that share uid 0.
	extraRoots int
}

func (a accounts) person(uid uint32) bool {
	found, known := a.byUID[uid]
	return uid >= FirstPersonUID && (!known || found.login)
}

func readAccounts(root string) (accounts, error) {
	found := accounts{byUID: map[uint32]account{}, admins: map[uint32]bool{}}
	passwd, err := readFields(filepath.Join(root, "etc/passwd"), passwdFields)
	if err != nil {
		return accounts{}, err
	}
	groups, err := readFields(filepath.Join(root, "etc/group"), groupFields)
	if err != nil {
		return accounts{}, err
	}
	var members, gids []string
	for _, fields := range groups {
		if slices.Contains(adminGroups, fields[0]) {
			gids = append(gids, fields[2])
			members = append(members, strings.Split(fields[3], ",")...)
		}
	}
	for _, fields := range passwd {
		uid, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			continue
		}
		listed := account{name: fields[0], group: fields[3], login: !slices.Contains(noLogin, path.Base(fields[6]))}
		if uid == 0 && listed.name != rootName && listed.login {
			found.extraRoots++
		}
		if _, seen := found.byUID[uint32(uid)]; !seen {
			found.byUID[uint32(uid)] = listed
		}
		if found.person(uint32(uid)) && (slices.Contains(members, listed.name) || slices.Contains(gids, listed.group)) {
			found.admins[uint32(uid)] = true
		}
	}
	if len(found.byUID) == 0 {
		return accounts{}, errNoRoot
	}
	return found, nil
}

// readFields answers the lines of a colon-separated file that hold the given number of fields.
func readFields(name string, fields int) ([][]string, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxAccountFileBytes))
	if err != nil {
		return nil, err
	}
	var rows [][]string
	for line := range strings.Lines(string(data)) {
		if row := strings.Split(strings.TrimSpace(line), ":"); len(row) == fields {
			rows = append(rows, row)
		}
	}
	return rows, nil
}
