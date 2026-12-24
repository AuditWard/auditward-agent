package client

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/AuditWard/auditward-agent/internal/inventory"
)

// The inventory endpoint's limits: the gzip body, the JSON it inflates to, and the objects and lists in that JSON.
const (
	MaxInventoryGzip       = 2 << 20
	MaxInventoryJSON       = 4 << 20
	MaxInventoryContainers = inventory.MaxPackages + 64
)

var ErrInventoryTooLarge = errors.New("the package inventory is over the server's limits")

// EncodeInventory writes the snapshot as one gzip member of JSON, or answers ErrInventoryTooLarge when the server
// would refuse it.
func EncodeInventory(snapshot inventory.Snapshot) ([]byte, error) {
	if len(snapshot.Packages) == 0 {
		return nil, inventory.ErrNoPackages
	}
	if len(snapshot.Packages) > inventory.MaxPackages {
		return nil, fmt.Errorf("%w: %d packages", ErrInventoryTooLarge, len(snapshot.Packages))
	}
	var document bytes.Buffer
	encoder := json.NewEncoder(&document)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(snapshot); err != nil {
		return nil, err
	}
	raw := bytes.TrimSuffix(document.Bytes(), []byte("\n"))
	if len(raw) > MaxInventoryJSON {
		return nil, fmt.Errorf("%w: %d bytes of JSON", ErrInventoryTooLarge, len(raw))
	}
	if containers := bytes.Count(raw, []byte("{")) + bytes.Count(raw, []byte("[")); containers > MaxInventoryContainers {
		return nil, fmt.Errorf("%w: %d objects and lists", ErrInventoryTooLarge, containers)
	}
	compressed, err := gzipMember(raw)
	if err != nil {
		return nil, err
	}
	if len(compressed) > MaxInventoryGzip {
		return nil, fmt.Errorf("%w: %d bytes gzipped", ErrInventoryTooLarge, len(compressed))
	}
	return compressed, nil
}

// gzipMember compresses raw into one gzip member, the only form the agent endpoints inflate.
func gzipMember(raw []byte) ([]byte, error) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(raw); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}
