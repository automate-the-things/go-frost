package suiteutil

import (
	"encoding/hex"
	"testing"
)

func TestDomainSeparate(t *testing.T) {
	for _, tt := range []struct {
		name string
		data []byte
		want string
	}{
		{"data", []byte("data"), "contexttagdata"},
		{"empty", []byte{}, "contexttag"},
		{"nil", nil, "contexttag"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := string(DomainSeparate("context", "tag", tt.data)); got != tt.want {
				t.Errorf("DomainSeparate = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestExpandMessageXMDVectors uses the SHA-256 vectors of RFC 9380 Appendix K.1.
func TestExpandMessageXMDVectors(t *testing.T) {
	const dst = "QUUX-V01-CS02-with-expander-SHA256-128"
	for _, tt := range []struct {
		name string
		msg  string
		size int
		want string
	}{
		{"empty 32", "", 32, "68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235"},
		{"abc 32", "abc", 32, "d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615"},
		{
			"empty 128", "", 128,
			"af84c27ccfd45d41914fdff5df25293e221afc53d8ad2ac06d5e3e29485dadbe" +
				"e0d121587713a3e0dd4d5e69e93eb7cd4f5df4cd103e188cf60cb02edc3edf18" +
				"eda8576c412b18ffb658e3dd6ec849469b979d444cf7b26911a08e63cf31f9dc" +
				"c541708d3491184472c2c29bb749d4286b004ceb5ee6b9a7fa5b646c993f0ced",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := hex.EncodeToString(ExpandMessageXMD([]byte(tt.msg), []byte(dst), tt.size)); got != tt.want {
				t.Errorf("ExpandMessageXMD = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestExpandMessageXMDPanicsOnInvalidParameters(t *testing.T) {
	const want = "FROST library bug: expandMessageXMD called with invalid parameters"
	for _, tt := range []struct {
		name string
		dst  []byte
		size int
	}{
		{"more than 255 blocks", nil, 255*32 + 1},
		{"tag longer than 255 bytes", make([]byte, 256), 32},
	} {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if got := recover(); got != want {
					t.Errorf("panic = %v, want %q", got, want)
				}
			}()
			ExpandMessageXMD(nil, tt.dst, tt.size)
		})
	}
}
