package client

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	DefaultStateDir  = "/var/lib/auditward-agent"
	DefaultTokenFile = "/etc/auditward-agent/enrollment-token"
	CredentialFile   = "credential"
	stateDirMode     = 0o700
	credentialMode   = 0o600
	secretFileBytes  = 4096
	othersWrite      = 0o022
)

// CheckStateDir refuses a state directory the agent's user does not hold alone: a symbolic link, something other
// than a directory, one owned by another user, or one that group or others can write to.
func CheckStateDir(info fs.FileInfo, euid int) error {
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return errors.New("is a symbolic link")
	case !info.IsDir():
		return errors.New("is not a directory")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || int(stat.Uid) != euid {
		return fmt.Errorf("is not owned by the agent's user (uid %d)", euid)
	}
	if info.Mode().Perm()&othersWrite != 0 {
		return fmt.Errorf("can be written by group or others (mode %o)", info.Mode().Perm())
	}
	return nil
}

// PrepareStateDir creates the state directory, checks it with CheckStateDir and tightens it to 0700. It opens the
// directory without following a link, so the directory checked is the one changed.
func PrepareStateDir(dir string) error {
	if err := os.MkdirAll(dir, stateDirMode); err != nil {
		return fmt.Errorf("creating the state directory %s: %w", dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("reading the state directory %s: %w", dir, err)
	}
	if err := CheckStateDir(info, os.Geteuid()); err != nil {
		return fmt.Errorf("the state directory %s %w", dir, err)
	}
	handle, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("opening the state directory %s: %w", dir, err)
	}
	defer handle.Close()
	if info, err = handle.Stat(); err != nil {
		return fmt.Errorf("reading the state directory %s: %w", dir, err)
	}
	if err := CheckStateDir(info, os.Geteuid()); err != nil {
		return fmt.Errorf("the state directory %s %w", dir, err)
	}
	if err := handle.Chmod(stateDirMode); err != nil {
		return fmt.Errorf("setting the mode of the state directory %s: %w", dir, err)
	}
	return nil
}

// SaveCredential replaces the credential file, so a crash never leaves half a credential.
func SaveCredential(dir string, credential string) error {
	if err := replaceFile(filepath.Join(dir, CredentialFile), []byte(credential+"\n")); err != nil {
		return fmt.Errorf("storing the credential in %s: %w", dir, err)
	}
	return nil
}

// replaceFile writes a new 0600 file next to path and renames it over it, so a crash leaves the old or the new file,
// never half of one, and a link planted at path is replaced, never written through.
func replaceFile(path string, data []byte) error {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	name := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"-"+hex.EncodeToString(suffix))
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, credentialMode)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Chmod(credentialMode)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

// readRegular reads up to limit+1 bytes of a regular file, so a caller can tell one over its limit.
func readRegular(path string, flags int, limit int) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|flags, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(file, int64(limit)+1))
}

func readSecret(path string, flags int) (string, error) {
	data, err := readRegular(path, flags, secretFileBytes)
	if err != nil {
		return "", err
	}
	if len(data) > secretFileBytes {
		return "", fmt.Errorf("%s is larger than %d bytes", path, secretFileBytes)
	}
	return strings.TrimSpace(string(data)), nil
}

// LoadCredential answers an error wrapping fs.ErrNotExist while the host is not enrolled.
func LoadCredential(dir string) (string, error) {
	path := filepath.Join(dir, CredentialFile)
	credential, err := readSecret(path, syscall.O_NOFOLLOW)
	if err != nil {
		return "", fmt.Errorf("reading the credential: %w", err)
	}
	if credential == "" {
		return "", fmt.Errorf("the credential file %s is empty", path)
	}
	return credential, nil
}

func ReadToken(path string) (string, error) {
	token, err := readSecret(path, 0)
	if err != nil {
		return "", fmt.Errorf("reading the enrollment token: %w", err)
	}
	if token == "" {
		return "", fmt.Errorf("the enrollment token file %s is empty", path)
	}
	return token, nil
}
