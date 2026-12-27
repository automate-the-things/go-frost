package encoding

import (
	"bytes"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost/helpers/testutil"
)

func TestEncodeIdentifier(t *testing.T) {
	testCases := []struct {
		groupName string
		want      []byte
	}{
		{"ed25519", append([]byte{4, 3, 2, 1}, make([]byte, 28)...)},
		{"p256", append(make([]byte, 28), 1, 2, 3, 4)},
	}
	for _, tc := range testCases {
		t.Run(tc.groupName, func(t *testing.T) {
			got := EncodeIdentifier(testutil.NewMockGroupWithName(tc.groupName), 0x01020304)
			if !bytes.Equal(got, tc.want) {
				t.Errorf("EncodeIdentifier() = %x, want %x", got, tc.want)
			}
		})
	}
}
