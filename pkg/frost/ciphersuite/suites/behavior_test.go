package suites_test

import (
	"bytes"
	"crypto/fips140"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"filippo.io/edwards25519"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/suites"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/group/ed25519"
)

const (
	pinnedInput   = "pinned input"
	pinnedMessage = "pinned message"
)

// hashPin holds the hex output of one hash function.
type hashPin struct {
	name  string
	input string // output for pinnedInput
	empty string // output for the empty input and for nil
}

// suitePin holds literal outputs of one ciphersuite.
type suitePin struct {
	id     ciphersuite.CiphersuiteID
	hashes []hashPin

	publicKey string
	signature string // over pinnedMessage, valid under publicKey

	badR         string // not an element encoding
	identityR    string // the identity encoding of the group
	badRErr      error
	identityRErr error
	badZErr      error // for a z of 0xff bytes

	// Error texts as literals: a text taken from the errors above would
	// follow a change of the production text.
	badRText      string
	identityRText string
	badZText      string
}

func errInvalidEncoding(reason string) error {
	return frost.NewParameterError("data", reason, frost.ErrDeserializationFailed)
}

var suitePins = []suitePin{
	{
		id: "FROST-ED25519-SHA512-v1",
		hashes: []hashPin{
			{"H1", "414abf18e2bff5d4e3cba24c6f1e313f91227c3339c296364e03e9cee185bc0a", "8be012df426bf4a9e4a75b1082a48ebb55f401343df2c92a7b31b7fba4cb6e0b"},
			{"H2", "70953a4d9e49f7e036c6619fb8a6902ed823325cbb781c7876797b84f378500f", "9ef5a0ea93678eb78d69b33367e129543b0d8520122c42e7dfe9d1977f6c3a0c"},
			{"H3", "2f66357cbc8cf1e152acbff23fe76098d556ab90607508830dd475ddc42a2a07", "4151eac912f309f2b3ef734e49e548452494c98e0c49c6da001cdb77e332f40f"},
			{"H4", "a9a821ddab7f06fdf3915ebc7f757448f3a2806d654aa256fd3114c5c84e676c93fb513757af25cda460e03b75e00d127648d9523246eebb7771211a33972a9c", "abc695bbb71a4d088cfe07bf0e6ca02333ec517b122c366e7fabbb8596afdcba3e2cb893827d38f8747ee9f570b124dfc871ef13a159aedba3f6f9ed54daa7d1"},
			{"H5", "c2143daadacd139a3c08a98572356a89ec6d8334645c5c612b495580f9a1c88d1c84f8a288cce8b332c05cd38d626d58edc31fa771b650e3596e76b71ccd157e", "0c19c3d439bb3bc7c17153e2add75b37cf63161854ff3b3947a3862879a313b0d4051cf7b30f375695409d16aad53619a6dfb8a63ab62c4338e7b0dbe6ca92f5"},
			{"HDKG", "be119adc1f685bbc4ef2fdaa2af5149365f08d611ac55453bd4d931d89dbac09", "7b996ba4b42758b705f82a0faf6a0bb25a9ef0d3fb294e64d9499b59a54a8c0e"},
			{"HID", "52d05a9df92730a9ee8f411328c3d30d54871941f106377f8ea69a084bafc40f", "a5160fc234dc01795ab61a77eb02f6478864d548c29746b11cf9b0ba5f3c4509"},
		},
		publicKey:     "0a5c0b6f86a603a1fe1784bc80e19c96c2adaba59ccb1a0ea1575b0a5e6b434f",
		signature:     "f5c0731cbe3f32ebed6b58ae97f6b35522c211ee5fd808b79694472bbcb38f8e4bbd3b976d1747f2732907f7920fb70f5d8093fc001bfac17d43b1e7babd7205",
		badR:          "02" + strings.Repeat("00", 31),
		identityR:     "01" + strings.Repeat("00", 31),
		badRErr:       errInvalidEncoding("invalid element encoding"),
		identityRErr:  frost.ErrIdentityElement,
		badZErr:       errInvalidEncoding("invalid scalar encoding"),
		badRText:      "verification failed for signature: failed to deserialize R: parameter data is invalid: invalid element encoding: deserialization failed",
		identityRText: "verification failed for signature: failed to deserialize R: identity element not allowed",
		badZText:      "verification failed for signature: failed to deserialize z: parameter data is invalid: invalid scalar encoding: deserialization failed",
	},
	{
		id: "FROST-RISTRETTO255-SHA512-v1",
		hashes: []hashPin{
			{"H1", "4fa4c20b71654ad217dce71d24f191b149a51090a7663685a4d9bb52a925a405", "3372ec30f04ae8bada18944af1beecec3b50cd312a1fcaeb87d36637bdbaee05"},
			{"H2", "b8fd0959cecf04cb7da42f11f3c7a53762b48c7fbbe3ba749bc32bbd9410f906", "8ec44ffa1de2ede3c46e0f1d79d86c263fbb0eada6d1f9a8adf20c016b2fd303"},
			{"H3", "7a405d4c2bff52f213baf03b805cd324f16e7c439a1bca68165ca3236350110e", "064f28a7aa5046271687363297a4ca97adb7c6e1f1c0e486f96ee7261434b209"},
			{"H4", "72a9859e76e2bcc5b78f230e72d49eaf2b797efe078b6227769c3fb9a582ab823eaf0dd35e154b4dd0aa5d8621d380fe7443d69ebfdae01c0f45a584c1b4f5d0", "176bb70d277caffe8dc5e25086c2645bb1f84046fc71b91601cfdc6b494c5fe6c595ae63487d7e83c0a53818afca18aaccbf6e0d0d78905dd067134f1c02a345"},
			{"H5", "573e390febb73b13b6f2edbf91c11beb795a7f9cac1c1cc93e1bfc080b7e14cccb3ef86d86b27ce8a0705a88c0aa70e046d961dabdb6d84be184aa7182741225", "8d9c1a73c4368b39c5bb6bc040006c5c80374172dd209e8c79796d7d09a53e0fd32aa9a975fb10ff2efe6cbe6128dc275721220acbbf9378705922a66d5e2775"},
			{"HDKG", "414413f08d4716eee42e30e2e1632edc75292b1d3d3d6f384c00a35579168403", "6dfe0dc484fd20610251742d00a3149dfc715382154032038293c70de0ffd80c"},
			{"HID", "6a413da02b2cbd7a1b13a51efa5229fa2213996bbe6dfbbeb4d8c03439102704", "550442b2c8aaf1b0ff4a70e2a07f46d8e12c75d5a2aa13b8a4276d37b5fe1101"},
		},
		publicKey:     "0a69c0d8d6e7f6c2af8cb3a8b40aab602ad69b92be411c4834ecec15b15c3e76",
		signature:     "448de058be6cc0ed13b503c7b00734778e85997186d533ad1a964e3325c95b5caacdfd3a5bdf5268524f3f26c88662fa9420bac24bac2c3dc57da3f11c4d3103",
		badR:          strings.Repeat("ff", 32),
		identityR:     strings.Repeat("00", 32),
		badRErr:       errInvalidEncoding("invalid element encoding"),
		identityRErr:  frost.ErrIdentityElement,
		badZErr:       errInvalidEncoding("invalid scalar encoding"),
		badRText:      "verification failed for signature: failed to deserialize R: parameter data is invalid: invalid element encoding: deserialization failed",
		identityRText: "verification failed for signature: failed to deserialize R: identity element not allowed",
		badZText:      "verification failed for signature: failed to deserialize z: parameter data is invalid: invalid scalar encoding: deserialization failed",
	},
	{
		id: "FROST-ED448-SHAKE256-v1",
		hashes: []hashPin{
			{"H1", "793b816fcb7342b7f863f05bd5ba8938f1a64fad51136d9004f8424addc768a9b9791fab7988c6ad876d72fa5c5dc08d2264a2fa017dea1100", "6bd8c6ca4446acccb3021336d8495cab6dda5f934a6e89bf90a2f4df7de89b73cf5d797ca413c98dbca1ed1b6a04f600f432e32d50d46a1800"},
			{"H2", "70a0bb22f081df5d126137d6b7e0e68adf262e66216f329bbfdd7d9948a2aa115e6f2dfaa799e358ba64f9f1c8f67d24bfbdbb9c414b422c00", "2729b757976afd2b1db4282de1d53b5cff690b94dbe1a2112a56363002c908bb661fbe88798e32ce8457b60b47034726a88c5d5c8447d13000"},
			{"H3", "e02af24f46807ebc03c0227d72db597898d6d3a1f540ba1f79d663939cc30d493027bb769eafee38be80e50b0b8c1b3b031ec10afc66842100", "f1b59df31b30d4d3ca4c430aa46b4119975369aeb62607ce45b497fd32e3e465b29cf519500812c10e04c5a2e618bfdb15094cbe8517b62a00"},
			{"H4", "7ef53f216b9afe82ce1de70834e79bb135792333a8eae2b9558da30332605e904158e8bf97020ba029e6d02888df11936c08ca78c8a28d735cc9d9347379e4d99d37d38a410f6c2d2802967f5b27c3ed8a7ab1ea55304d5434a2747a9b18d85dfa5a1cfbf571e5402f76e673f6698987fa55", "a869b499a98937cce988e2af6aa206e42d814a5841e2d4710933685f65eedf3afeb18418a8f58372ef3e95575758eabaefc535b70654c36bba5479231a7197555ebc76bbd72448ca972a20acca8a42f404deb2964991ce86d67bdc523b3efd165f91f79be619b8f1b7b2af94cf6a10ed60c8"},
			{"H5", "269e87e55303e19660b2af24b470730bf99aa6d20db364e70fc8df0631c16bfa4b4ce8964580ae9ed2df0b4803310d3de45a4045b99baa2eba9bfa957e13e4f2478f99e638a08457fa1750e642febc0c4e71084b0b73020ef3ed34c8ce3d60e5f9580e7360e183f1643c523c1b1677f71d3e", "25f771f983c21f8f476204ac36807371ec09153cdae9c0b034bb694f8cecdab095c83d39eb49fb0984a4271b1b8763524f6e498537146165800dc7928425eabdc7ad236f7faaa1c2b3009673e61c47be667f6f8c835a944305ae15232cf66b3ef9e3ac10e2e7ae453391fd40942c1d776d7b"},
			{"HDKG", "d516ab7d80955d97af01aee0f739a8d63919cbfced2cbe9151c0b1e9f569d078bb594e856121cbaa7d6bad15ffa48fc1cfa59c2c0c0dc41000", "a0fa8ea057ae651d9351d888cc8bbbca9b301fff41904c61328d2c95fe6a1484ee5a01a7e3e857bc42d7c320325063db3170be5dfc6c760f00"},
			{"HID", "ce8910bf5fc6164e24fc0978ee467bdd0a4302ed19a9a7abdb06390602eee881454e61ba08c0041e1656da122e0424a84abecc0d9120e21000", "9df18654e4abbb0330097db9858cec9d6cd5b4093e9bf28828ca71fac0df066c0be57ac5a9f9477a56a6281630e06539f880073f5ab0e53a00"},
		},
		publicKey:     "2c9d99e741c39997e4652eba03bb7e96d317f26c0ba969d8fa7a8703b7fdf078b059eb5d42dd0929983215548788840fe73d4a18c207262d00",
		signature:     "6298d7d47bb0e19ab5ff8cd4eeb3888a16bb848f857d6de77281556a828631f195f906cb8076187e641a95812003e274431d97991774721b00b3fed8930ad18318a05b0c2a8c04fc850fcc837fac3f18868064a74327442b5adb75285a6f675c6583dcf8e241bb545498bd7e09364b393a00",
		badR:          strings.Repeat("ff", 57),
		identityR:     "01" + strings.Repeat("00", 56),
		badRErr:       errInvalidEncoding("failed to decode point"),
		identityRErr:  frost.ErrIdentityElement,
		badZErr:       errInvalidEncoding("scalar value >= group order"),
		badRText:      "verification failed for signature: failed to deserialize R: parameter data is invalid: failed to decode point: deserialization failed",
		identityRText: "verification failed for signature: failed to deserialize R: identity element not allowed",
		badZText:      "verification failed for signature: failed to deserialize z: parameter data is invalid: scalar value >= group order: deserialization failed",
	},
	{
		id: "FROST-P256-SHA256-v1",
		hashes: []hashPin{
			{"H1", "affb1319bd7147338e8dc73da57fd52e890f4e7920d3891c72fdb3228c7273b1", "a9b41eefd460d4bad4dbb874934d07d44f511192dc43e76b77eae46a246cdeb8"},
			{"H2", "a6ef7d1a5555840dcdbf849929bf44c7b5e4af345726aa4635254ec0ebb5a223", "84d252fc47cb42286f53e99225fd13c881b76fe30d9589af14f1d4f299aa9bb7"},
			{"H3", "725c6f8a0c413a17bc47cdc1f01b641e1c8c1a8cac01a9d75a9fc709b654735c", "1d66518a96f037034aa40b1fa3d33e04ec5b44ec8e74b8e021b5619ed4d08074"},
			{"H4", "c5f4ad40e08392842c500245201c995873b21666d18a237653d5d56d8ef5e172", "a5654f87893b068795dee4fc0b063d6d35f2bee5fae11d069c2ec95855b6d7fd"},
			{"H5", "48f1347f944afdc1b133d4f955cf9f07a580d06e254f8758c15aeab416c8e2d9", "577689bc35ed1b3a052376de5b9fdece4742fc42531d93ab32e6ce867c222a53"},
			{"HDKG", "75bcb84e1f29407dd4ed85baa0dd6d3b016470380c72067a4d3d28476b9792af", "d3abfdbcbbe41e3716a458a3ea2818195d81fd8fb22cc49d840f4d6863ac1f21"},
			{"HID", "33a11d5490596d559a3d3a855a6f0d014237bc6121fa03c53038369fdc717a7b", "030e6590e54cfbe26de9edaaaee6b3830ccbe1709b3602ea816231fb47c1ef72"},
		},
		publicKey:     "03de6d19f074ee82bdc95ff008da078d9620c144f9aef1779fe6bc2869243f6a42",
		signature:     "03d152495fb080f55035f7ff7d577f6e1e1d1e822e726c30abbf116e9125e00a8eb74d07d055e48d83fe20772686f6f32099fb53e38d7b808b008aab115e308612",
		badR:          strings.Repeat("ff", 33),
		identityR:     strings.Repeat("00", 33),
		badRErr:       errInvalidEncoding("invalid compressed point encoding"),
		identityRErr:  errInvalidEncoding("invalid compressed point encoding"),
		badZErr:       errInvalidEncoding("scalar value exceeds group order"),
		badRText:      "verification failed for signature: failed to deserialize R: parameter data is invalid: invalid compressed point encoding: deserialization failed",
		identityRText: "verification failed for signature: failed to deserialize R: parameter data is invalid: invalid compressed point encoding: deserialization failed",
		badZText:      "verification failed for signature: failed to deserialize z: parameter data is invalid: scalar value exceeds group order: deserialization failed",
	},
	{
		id: "FROST-secp256k1-SHA256-v1",
		hashes: []hashPin{
			{"H1", "3382112b9963f9541791deac57799a8eed181b94422140ef07cdf23494141cd0", "28d6cedb3fba18f85dbb373d8b01328464bf020f6ad651d877998f70f2980fd0"},
			{"H2", "cc35a2cb9443883c608f5b5d9e37b2a91dd1c889230c56362e7de4c6368f25fd", "ac6482b13a7f3ae0cbb38157c557f1857bf480c77c63e19e73e8070d98c86fc3"},
			{"H3", "aeacb2b6b0c4e07ab0655fb8f7a983a4a84fc95cb4ec2e0275decb5d536dd8f8", "2da9f94fe1dde8b15546272af0cad7c8ba7c4a58e8ec7087521055161c8fbc03"},
			{"H4", "d339bcf6cb74f457234bc32cea27788e2558e153001db1be56cb5845035b642b", "578967b1c52aeeb9d8c64aa02fbe2cf7f171b58f2547dbeb349be5eff9ba1549"},
			{"H5", "9bc376f6e6e5f55135ccef690b4fcd17472995fcc3e30c1897f11028317f0e91", "2617560463b439ac89eb9f65899dc1f7573b445f005eafb005e76c4e2d83b496"},
			{"HDKG", "f72d4082fa1c0367764a5c917bed44dd032be6bbcd25428f15209b112d3260a3", "36b1021b497d704484e2822bb00e4c3ceecc69cb80ed02c5bf35259f9da27609"},
			{"HID", "29c5e9b49a3b122699f0b4283fca02b546f56010ae7cbb0180226fce4fd2560d", "e42a46201d4ead97ef5c0d751093fbb7598bccbbf44d82ec087e8740e682dec2"},
		},
		publicKey:     "023a7d56214a3622fe2c3e1e94f9baae3cc7b133b54ac7e169ca56e994151ac868",
		signature:     "023083de9a5b9448ea8c083a1a7f7f3fb1a05d0747516d31415a6907e6f1ba904837c0e5cf1f345d4228011a9e7b1c67458bf8e9882a8394a6aa01f2d46391ef71",
		badR:          strings.Repeat("ff", 33),
		identityR:     strings.Repeat("00", 33),
		badRErr:       errInvalidEncoding("invalid compressed point encoding"),
		identityRErr:  errInvalidEncoding("invalid compressed point encoding"),
		badZErr:       errInvalidEncoding("scalar value exceeds group order"),
		badRText:      "verification failed for signature: failed to deserialize R: parameter data is invalid: invalid compressed point encoding: deserialization failed",
		identityRText: "verification failed for signature: failed to deserialize R: parameter data is invalid: invalid compressed point encoding: deserialization failed",
		badZText:      "verification failed for signature: failed to deserialize z: parameter data is invalid: scalar value exceeds group order: deserialization failed",
	},
}

// getSuite returns the suite, or skips the calling test when FIPS 140-3
// enforcement refuses it. Call it from a subtest when other suites follow.
func getSuite(t *testing.T, id ciphersuite.CiphersuiteID) ciphersuite.Ciphersuite {
	t.Helper()
	if fips140.Enforced() && !suites.FIPSSelectable(id) {
		t.Skipf("%s is refused under fips140=only", id)
	}
	cs, err := suites.Get(id)
	if err != nil {
		t.Fatalf("Get(%q): %v", id, err)
	}
	return cs
}

func TestHashOutputs(t *testing.T) {
	scalarBytes := func(h func([]byte) group.Scalar) func([]byte) []byte {
		return func(data []byte) []byte { return h(data).Bytes() }
	}
	for _, pin := range suitePins {
		t.Run(string(pin.id), func(t *testing.T) {
			cs := getSuite(t, pin.id)
			hashes := map[string]func([]byte) []byte{
				"H1":   scalarBytes(cs.H1),
				"H2":   scalarBytes(cs.H2),
				"H3":   scalarBytes(cs.H3),
				"H4":   cs.H4,
				"H5":   cs.H5,
				"HDKG": scalarBytes(cs.HDKG),
				"HID":  scalarBytes(cs.HID),
			}
			if len(pin.hashes) != len(hashes) {
				t.Errorf("%d hash functions pinned, want %d", len(pin.hashes), len(hashes))
			}
			for _, h := range pin.hashes {
				t.Run(h.name, func(t *testing.T) {
					for _, tt := range []struct {
						name  string
						input []byte
						want  string
					}{
						{"input", []byte(pinnedInput), h.input},
						{"empty", []byte{}, h.empty},
						{"nil", nil, h.empty},
					} {
						if got := hex.EncodeToString(hashes[h.name](tt.input)); got != tt.want {
							t.Errorf("%s = %s, want %s", tt.name, got, tt.want)
						}
					}
				})
			}
		})
	}
}

func TestVerifySignatureResults(t *testing.T) {
	const (
		nilKeyText        = "parameter publicKey is invalid: public key is nil: invalid parameters"
		identityKeyText   = "verification failed for signature: public key is identity element: identity element not allowed"
		invalidLengthText = "parameter signature is invalid: invalid signature length: invalid signature"
		mismatchText      = "verification failed for signature: signature verification failed: invalid signature"
	)
	var (
		nilKey        = frost.NewParameterError("publicKey", "public key is nil", frost.ErrInvalidParameters)
		identityKey   = frost.NewVerificationError("signature", "public key is identity element", frost.ErrIdentityElement)
		invalidLength = frost.NewParameterError("signature", "invalid signature length", frost.ErrInvalidSignature)
		mismatch      = frost.NewVerificationError("signature", "signature verification failed", frost.ErrInvalidSignature)
	)

	for _, pin := range suitePins {
		t.Run(string(pin.id), func(t *testing.T) {
			cs := getSuite(t, pin.id)
			g := cs.Group()
			key, err := g.DeserializeElement(mustDecodeHex(t, pin.publicKey))
			if err != nil {
				t.Fatalf("public key: %v", err)
			}
			signature := mustDecodeHex(t, pin.signature)
			r, z := signature[:g.ElementLength()], signature[g.ElementLength():]
			badR, identityR := mustDecodeHex(t, pin.badR), mustDecodeHex(t, pin.identityR)
			badZ := bytes.Repeat([]byte{0xff}, len(z))
			badRWant := frost.NewVerificationError("signature", "failed to deserialize R", pin.badRErr)

			for _, tt := range []struct {
				name      string
				message   string
				signature []byte
				key       group.Element
				want      error
				text      string
			}{
				{"valid", pinnedMessage, signature, key, nil, ""},
				{"changed message", pinnedMessage + ".", signature, key, mismatch, mismatchText},
				{"changed z", pinnedMessage, slices.Concat(r, g.NewScalar().Bytes()), key, mismatch, mismatchText},
				{"nil signature", pinnedMessage, nil, key, invalidLength, invalidLengthText},
				{"one byte short", pinnedMessage, signature[:len(signature)-1], key, invalidLength, invalidLengthText},
				{"one byte long", pinnedMessage, slices.Concat(signature, []byte{0}), key, invalidLength, invalidLengthText},
				{"nil key", pinnedMessage, signature, nil, nilKey, nilKeyText},
				{"nil key before length", pinnedMessage, nil, nil, nilKey, nilKeyText},
				{"identity key", pinnedMessage, signature, g.Identity(), identityKey, identityKeyText},
				{"identity key before length", pinnedMessage, nil, g.Identity(), identityKey, identityKeyText},
				{"bad R", pinnedMessage, slices.Concat(badR, z), key, badRWant, pin.badRText},
				{"bad R before bad z", pinnedMessage, slices.Concat(badR, badZ), key, badRWant, pin.badRText},
				{
					"identity R", pinnedMessage, slices.Concat(identityR, z), key,
					frost.NewVerificationError("signature", "failed to deserialize R", pin.identityRErr),
					pin.identityRText,
				},
				{
					"bad z", pinnedMessage, slices.Concat(r, badZ), key,
					frost.NewVerificationError("signature", "failed to deserialize z", pin.badZErr),
					pin.badZText,
				},
			} {
				t.Run(tt.name, func(t *testing.T) {
					checkError(t, cs.VerifySignature([]byte(tt.message), tt.signature, tt.key), tt.want, tt.text)
				})
			}
		})
	}
}

// checkError compares the type and fields of every error in the chain, the
// identity of the innermost one, and the text.
func checkError(t *testing.T, got, want error, text string) {
	t.Helper()
	for g, w := got, want; g != nil || w != nil; g, w = errors.Unwrap(g), errors.Unwrap(w) {
		if !sameError(g, w) {
			t.Fatalf("error = %#v, want %#v (in chain: %#v, want %#v)", got, want, g, w)
		}
	}
	if want == nil {
		return
	}
	if got.Error() != text {
		t.Errorf("error text = %q, want %q", got, text)
	}
	if g, w := innermost(got), innermost(want); g != w {
		t.Errorf("innermost error = %p, want %p", g, w)
	}
}

// sameError compares one link of an error chain: the concrete type and every
// field except the wrapped error, or the identity for any other type.
func sameError(got, want error) bool {
	switch w := want.(type) {
	case *frost.ParameterError:
		g, ok := got.(*frost.ParameterError)
		if !ok || g == nil {
			return false
		}
		gotFields, wantFields := *g, *w
		gotFields.Err, wantFields.Err = nil, nil
		return gotFields == wantFields
	case *frost.VerificationError:
		g, ok := got.(*frost.VerificationError)
		if !ok || g == nil {
			return false
		}
		gotFields, wantFields := *g, *w
		gotFields.Err, wantFields.Err = nil, nil
		return gotFields == wantFields
	default:
		return got == want
	}
}

func innermost(err error) error {
	for next := errors.Unwrap(err); next != nil; next = errors.Unwrap(err) {
		err = next
	}
	return err
}

// TestVerifySignatureEd25519Cofactor uses a public key with a component of
// order 8: the equation holds only after multiplication by the cofactor.
func TestVerifySignatureEd25519Cofactor(t *testing.T) {
	cs := getSuite(t, ciphersuite.Ed25519SHA512)
	g := cs.Group()
	torsion, err := new(edwards25519.Point).SetBytes(mustDecodeHex(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))
	if err != nil {
		t.Fatal(err)
	}
	secret, nonce := cs.H1([]byte("pinned signing key")), cs.H3([]byte("pinned nonce"))
	key := g.ScalarBaseMult(secret).Add(ed25519.NewElement(torsion))
	r := g.ScalarBaseMult(nonce)
	message := []byte("pinned message 0")
	c := cs.H2(slices.Concat(r.Bytes(), key.Bytes(), message))
	z := nonce.Add(c.Mul(secret))

	if g.ScalarBaseMult(z).Equal(r.Add(g.ScalarMult(key, c))) {
		t.Fatal("equation holds without the cofactor; the test needs another message")
	}
	if err := cs.VerifySignature(message, slices.Concat(r.Bytes(), z.Bytes()), key); err != nil {
		t.Errorf("VerifySignature = %v, want nil", err)
	}
}
