// Package encoding holds byte encodings shared by the FROST packages.
package encoding

import (
	"encoding/binary"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
)

// EncodeIdentifier returns the identifier as ScalarLength bytes in the group's native byte order.
func EncodeIdentifier(grp group.Group, id frost.Identifier) []byte {
	idBytes := make([]byte, grp.ScalarLength())
	idVal := uint32(id)

	if grp.ByteOrder() == group.BigEndian {
		binary.BigEndian.PutUint32(idBytes[len(idBytes)-4:], idVal)
	} else {
		for j := 0; j < 4 && j < len(idBytes); j++ {
			idBytes[j] = byte(idVal >> (8 * j))
		}
	}
	return idBytes
}
