// Package main provides the command-line interface for FROST operations.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/suites"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
	"github.com/jeremyhahn/go-frost/pkg/secmem"
)

var (
	// Version is set at build time via ldflags
	Version = "dev"
	// GitCommit is set at build time via ldflags
	GitCommit = "none"
	// BuildDate is set at build time via ldflags
	BuildDate = "unknown"
)

// addCiphersuiteFlag declares --ciphersuite on a subcommand; every subcommand uses it so the default lives in one place.
func addCiphersuiteFlag(fs *flag.FlagSet) *string {
	return fs.String("ciphersuite", "", "Ciphersuite to use (default ristretto255, or p256 under FIPS 140-3 mode)")
}

// getCiphersuite resolves --ciphersuite, exiting on an unknown name; empty selects the library default (P-256 under FIPS 140-3).
func getCiphersuite(name string) ciphersuite.Ciphersuite {
	suite, err := suites.ByName(name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n\nSupported ciphersuites:\n%s\n", err, getSupportedCiphersuites())
		os.Exit(1)
	}
	return suite
}

// getSupportedCiphersuites lists the supported ciphersuites for --help from the library's own table.
func getSupportedCiphersuites() string {
	defaultID := suites.Default()
	ids := suites.List()

	lines := make([]string, 0, len(ids))
	for _, id := range ids {
		line := fmt.Sprintf("  %-13s - %s", suites.ShortName(id), id)
		if suites.FIPSSelectable(id) {
			line += " [FIPS-selectable]"
		}
		if id == defaultID {
			line += " [default]"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// safeUintToUint32 converts uint to uint32 with bounds check.
// Panics if the value exceeds uint32 max (should be validated before calling).
func safeUintToUint32(v uint) uint32 {
	if v > math.MaxUint32 {
		panic("integer overflow: uint exceeds uint32 max")
	}
	return uint32(v)
}

// safeUint32ToUint16 converts uint32 to uint16 with bounds check.
// Panics if the value exceeds uint16 max (should be validated before calling).
func safeUint32ToUint16(v uint32) uint16 {
	if v > math.MaxUint16 {
		panic("integer overflow: uint32 exceeds uint16 max")
	}
	return uint16(v)
}

// readParticipantID converts the value of --id, exiting when it is missing or not an identifier.
// The flag is a string so that a malformed value exits 1 like every other bad identifier.
func readParticipantID(fs *flag.FlagSet, value string) uint16 {
	v, err := strconv.ParseUint(value, 0, 64)
	if value == "" || (err == nil && v == 0) {
		fmt.Fprintf(os.Stderr, "Error: participant id is required\n")
		fs.Usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid participant id %q, use a number from 1 to %d\n", value, math.MaxUint16)
		os.Exit(1)
	}
	id, err := checkIdentifier(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid participant id: %v\n", err)
		os.Exit(1)
	}
	return id
}

// checkIdentifier converts a participant identifier read from a flag, refusing one outside 1-65535.
func checkIdentifier(v uint64) (uint16, error) {
	if v < 1 || v > math.MaxUint16 {
		return 0, fmt.Errorf("identifier %d is out of range (1-%d)", v, math.MaxUint16)
	}
	return uint16(v), nil
}

// parseSigners parses a comma-separated list of signer identifiers, refusing a
// malformed, empty, out-of-range or repeated one. Spaces around an identifier are ignored.
// The result is in ascending order, as the commitment list must be.
func parseSigners(list string) ([]uint16, error) {
	parts := strings.Split(list, ",")
	ids := make([]uint16, 0, len(parts))
	seen := make(map[uint16]struct{}, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty identifier in %q, use comma-separated IDs (e.g., 1,2)", list)
		}
		v, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid identifier %q, use comma-separated IDs (e.g., 1,2)", part)
		}
		id, err := checkIdentifier(v)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("identifier %d is repeated", id)
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

// commitFiles writes the two files of the commit command. The nonces file is reserved
// first, and its descriptor stays open until finish or rollback so that its identity
// cannot be reused for another file.
type commitFiles struct {
	noncesPath string
	nonces     *os.File
	noncesInfo fs.FileInfo

	commitment []byte
	stream     *os.File    // the opened output when it is not a regular file
	temp       string      // the written commitment, to be renamed to dest
	dest       string      // the output path with every symlink resolved
	old        fs.FileInfo // the file at dest when it was checked, nil when there was none
}

// writeCommitFiles writes the nonces to a new file and then publishes the commitment.
// On failure it removes the nonces and temporary files it created.
func writeCommitFiles(noncesPath, commitmentPath string, nonces, commitment []byte) error {
	c, err := reserveNonces(noncesPath)
	if err != nil {
		return err
	}
	err = c.prepareCommitment(commitmentPath, commitment)
	if err == nil {
		err = c.writeNonces(nonces)
	}
	if err == nil {
		err = c.publishCommitment()
	}
	if err == nil {
		err = c.finish()
	}
	if err != nil {
		return errors.Join(err, c.rollback())
	}
	return nil
}

// reserveNonces creates an empty nonces file with owner-only permissions. It never
// opens an existing path, a dangling symlink included.
func reserveNonces(path string) (*commitFiles, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) //nolint:gosec // CLI intentionally writes user-specified files
	if errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("nonces file %s already exists; delete it once its signing round is finished or abandoned, or choose another --nonces path", path)
	}
	if err != nil {
		return nil, fmt.Errorf("writing nonces file: %w", err)
	}
	c := &commitFiles{noncesPath: path, nonces: f}
	if c.noncesInfo, err = f.Stat(); err != nil {
		return nil, errors.Join(fmt.Errorf("writing nonces file: %w", err), c.rollback())
	}
	return c, nil
}

// prepareCommitment refuses an output that is the nonces file, then writes the commitment
// to a temporary file next to its destination. An output that is not a regular file is
// kept open for publishCommitment instead.
func (c *commitFiles) prepareCommitment(path string, data []byte) error {
	c.commitment = data
	err := c.openOutput(path)
	if err == nil && c.stream == nil {
		err = c.writeTemporary()
	}
	if err != nil {
		return fmt.Errorf("writing commitment file: %w", err)
	}
	return nil
}

// openOutput opens path without creating or truncating it, and sets either stream or
// dest and old.
func (c *commitFiles) openOutput(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0) //nolint:gosec // CLI intentionally writes user-specified files
	if errors.Is(err, fs.ErrNotExist) {
		c.dest, err = resolveOutput(path)
		return err
	}
	if err != nil {
		return err
	}

	info, err := f.Stat()
	if err == nil && os.SameFile(info, c.noncesInfo) {
		err = errors.New("--output and --nonces are the same file")
	}
	if err != nil {
		return errors.Join(err, f.Close())
	}
	if !info.Mode().IsRegular() {
		c.stream = f
		return nil
	}

	c.old = info
	if err := f.Close(); err != nil {
		return err
	}
	c.dest, err = resolveOutput(path)
	return err
}

// writeTemporary writes the commitment next to dest. The name does not match the
// default pattern of collect-commitments.
func (c *commitFiles) writeTemporary() error {
	f, err := os.CreateTemp(filepath.Dir(c.dest), ".frost-commit-*.tmp")
	if err != nil {
		return err
	}
	c.temp = f.Name()

	_, err = f.Write(c.commitment)
	if err == nil && c.old != nil {
		err = f.Chmod(c.old.Mode().Perm())
	}
	return errors.Join(err, f.Close())
}

// resolveOutput follows the symlinks of path, whose last target may be missing.
func resolveOutput(path string) (string, error) {
	const maxLinks = 40
	for range maxLinks {
		dir, base := filepath.Split(path)
		if base == "" {
			return "", fmt.Errorf("%s is not a file name", path)
		}
		if dir == "" {
			dir = "."
		}
		dir, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return "", err
		}
		path = filepath.Join(dir, base)

		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) || (err == nil && info.Mode()&fs.ModeSymlink == 0) {
			return path, nil
		}
		if err != nil {
			return "", err
		}
		target, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			// filepath.Join would drop a ".." before the symlink in front of it is resolved.
			target = dir + string(filepath.Separator) + target
		}
		path = target
	}
	return "", errors.New("too many levels of symbolic links")
}

// writeNonces writes the nonces through the descriptor of the reserved file.
func (c *commitFiles) writeNonces(data []byte) error {
	_, err := c.nonces.Write(data)
	if err == nil {
		err = c.nonces.Sync()
	}
	if err != nil {
		return fmt.Errorf("writing nonces file: %w", err)
	}
	return nil
}

// publishCommitment puts the commitment at its destination, unless the nonces path or
// the destination no longer holds the file seen earlier.
func (c *commitFiles) publishCommitment() error {
	err := c.checkNonces()
	if err != nil {
		return err
	}
	if c.stream != nil {
		_, err = c.stream.Write(c.commitment)
		err = errors.Join(err, c.stream.Close())
		c.stream = nil
	} else if err = c.checkDestination(); err == nil {
		if err = os.Rename(c.temp, c.dest); err == nil {
			c.temp = ""
		}
	}
	if err != nil {
		return fmt.Errorf("writing commitment file: %w", err)
	}
	return nil
}

// checkDestination reports an error unless dest is as openOutput found it.
func (c *commitFiles) checkDestination() error {
	info, err := os.Lstat(c.dest)
	if errors.Is(err, fs.ErrNotExist) && c.old == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if c.old == nil || !os.SameFile(info, c.old) {
		return fmt.Errorf("%s was changed by another process", c.dest)
	}
	return nil
}

// checkNonces reports an error unless the nonces path holds the reserved file.
func (c *commitFiles) checkNonces() error {
	info, err := os.Lstat(c.noncesPath)
	if err != nil {
		return fmt.Errorf("checking nonces file: %w", err)
	}
	if !os.SameFile(info, c.noncesInfo) {
		return fmt.Errorf("nonces file %s was replaced by another process", c.noncesPath)
	}
	return nil
}

// finish checks that the published commitment still has its nonces and closes the nonces file.
func (c *commitFiles) finish() error {
	err := c.checkNonces()
	if err == nil {
		err = c.nonces.Close()
	}
	if err != nil {
		return fmt.Errorf("the new commitment has no usable nonces, do not share it: %w", err)
	}
	return nil
}

// rollback empties the nonces file, removes it if its path still holds it, and removes
// the temporary commitment file. It returns every cleanup error.
func (c *commitFiles) rollback() error {
	var errs []error
	report := func(step string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", step, err))
		}
	}

	report("emptying nonces file", c.nonces.Truncate(0))
	info, err := os.Lstat(c.noncesPath)
	created := err == nil && c.noncesInfo != nil && os.SameFile(info, c.noncesInfo)
	report("closing nonces file", c.nonces.Close())
	switch {
	case created:
		report("removing nonces file", os.Remove(c.noncesPath))
	case err == nil:
		report("removing nonces file", fmt.Errorf("%s is not the file this run created and was left in place", c.noncesPath))
	case !errors.Is(err, fs.ErrNotExist):
		report("removing nonces file", err)
	}

	if c.stream != nil {
		report("closing commitment output", c.stream.Close())
	}
	if c.temp != "" {
		report("removing temporary commitment file", os.Remove(c.temp))
	}
	return errors.Join(errs...)
}

func main() {
	// Initialize secure memory subsystem (mlock, interrupt handlers)
	secmem.Init()
	os.Exit(run())
}

// run dispatches the requested subcommand and returns the process exit code.
// It is kept separate from main so that the deferred secmem.Purge still runs
// on the failure paths; os.Exit does not run deferred functions.
func run() int {
	defer secmem.Purge()

	if len(os.Args) < 2 {
		printUsage()
		return 1
	}

	switch os.Args[1] {
	case "version", "--version", "-v":
		printVersion()
	case "help", "--help", "-h":
		printUsage()
	case "keygen":
		keygenCommand()
	case "sign":
		signCommand()
	case "commit":
		commitCommand()
	case "collect-commitments":
		collectCommitmentsCommand()
	case "sign-share":
		signShareCommand()
	case "collect-shares":
		collectSharesCommand()
	case "aggregate":
		aggregateCommand()
	case "verify":
		verifyCommand()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		return 1
	}

	return 0
}

func printVersion() {
	fmt.Printf("%s\n", Version)
}

func printUsage() {
	fmt.Println("FROST Threshold Signature Scheme")
	fmt.Println("RFC 9591 Implementation")
	fmt.Println()
	fmt.Println("Usage: frost <command> [options]")
	fmt.Println()
	fmt.Println("Commands:")
	fmt.Println("  keygen       Generate key shares for participants")
	fmt.Println("  sign         Create a threshold signature (local testing)")
	fmt.Println()
	fmt.Println("Distributed Signing:")
	fmt.Println("  commit               Round 1: Generate nonce and commitment")
	fmt.Println("  collect-commitments  Coordinator: Collect all commitments into one file")
	fmt.Println("  sign-share           Round 2: Create signature share")
	fmt.Println("  collect-shares       Coordinator: Collect all shares into one file")
	fmt.Println("  aggregate            Aggregate signature shares into final signature")
	fmt.Println()
	fmt.Println("Verification:")
	fmt.Println("  verify       Verify a threshold signature")
	fmt.Println()
	fmt.Println("Other:")
	fmt.Println("  version      Show version information")
	fmt.Println("  help         Show this help message")
	fmt.Println()
	fmt.Println("Run 'frost <command> --help' for more information on a command.")
}

func keygenCommand() {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	minSigners := fs.Uint("min", 2, "Minimum number of signers (threshold)")
	maxSigners := fs.Uint("max", 3, "Maximum number of signers (total participants)")
	output := fs.String("output", "frost-keys.json", "Output file for key packages")
	ciphersuiteFlag := addCiphersuiteFlag(fs)

	fs.Usage = func() {
		fmt.Println("Usage: frost keygen [options]")
		fmt.Println()
		fmt.Println("Generate FROST key shares for threshold signing")
		fmt.Println()
		fmt.Println("Options:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Supported Ciphersuites:")
		fmt.Println(getSupportedCiphersuites())
		fmt.Println()
		fmt.Println("Example:")
		fmt.Println("  frost keygen --min 2 --max 3 --ciphersuite ristretto255 --output keys.json")
		fmt.Println("  frost keygen --min 2 --max 3 --ciphersuite ed25519 --output keys.json")
	}

	if err := fs.Parse(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	if *minSigners < 2 {
		fmt.Fprintf(os.Stderr, "Error: min must be at least 2\n")
		os.Exit(1)
	}

	if *minSigners > *maxSigners {
		fmt.Fprintf(os.Stderr, "Error: min cannot exceed max\n")
		os.Exit(1)
	}

	// Validate bounds for uint32/uint16 conversion
	if *maxSigners > math.MaxUint16 {
		fmt.Fprintf(os.Stderr, "Error: max signers exceeds maximum value (%d)\n", math.MaxUint16)
		os.Exit(1)
	}

	// Create ciphersuite
	suite := getCiphersuite(*ciphersuiteFlag)
	grp := suite.Group()

	// Generate participant IDs
	participantIDs := make([]frost.Identifier, *maxSigners)
	for i := uint(0); i < *maxSigners; i++ {
		participantIDs[i] = frost.Identifier(safeUintToUint32(i + 1))
	}

	// Generate secret
	secret, err := grp.RandomScalar()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating secret: %v\n", err)
		os.Exit(1)
	}

	// Generate shares
	dealer := keygen.NewDealer(suite)
	keyPackages, groupPublicKey, err := dealer.GenerateShares(secret, safeUintToUint32(*minSigners), safeUintToUint32(*maxSigners), participantIDs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating shares: %v\n", err)
		os.Exit(1)
	}

	// Prepare output data
	outputData := struct {
		MinSigners     uint32             `json:"min_signers"`
		MaxSigners     uint32             `json:"max_signers"`
		GroupPublicKey string             `json:"group_public_key"`
		KeyPackages    []KeyPackageExport `json:"key_packages"`
	}{
		MinSigners:     safeUintToUint32(*minSigners),
		MaxSigners:     safeUintToUint32(*maxSigners),
		GroupPublicKey: hex.EncodeToString(groupPublicKey.Bytes()),
		KeyPackages:    make([]KeyPackageExport, len(keyPackages)),
	}

	for i, pkg := range keyPackages {
		secretShareBytes := pkg.SecretShare.Bytes()
		outputData.KeyPackages[i] = KeyPackageExport{
			Identifier:  safeUint32ToUint16(uint32(pkg.Identifier)),
			SecretShare: newSecretHex(secretShareBytes),
			PublicKey:   hex.EncodeToString(pkg.GroupPublicKey.Bytes()),
		}
		secmem.ZeroBytes(secretShareBytes)
	}

	// Write to file
	data, err := json.MarshalIndent(outputData, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling output: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*output, data, 0600); err != nil {
		secmem.ZeroBytes(data)
		fmt.Fprintf(os.Stderr, "Error writing output file: %v\n", err)
		os.Exit(1)
	}
	secmem.ZeroBytes(data)

	// Scrub the hex-encoded secret shares held by the output struct
	for i := range outputData.KeyPackages {
		outputData.KeyPackages[i].SecretShare.zero()
	}

	fmt.Printf("Generated %d key packages (%d-of-%d threshold)\n", *maxSigners, *minSigners, *maxSigners)
	fmt.Printf("Group public key: %s\n", hex.EncodeToString(groupPublicKey.Bytes()))
	fmt.Printf("Key packages saved to: %s\n", *output)
}

type KeyPackageExport struct {
	Identifier  uint16    `json:"identifier"`
	SecretShare secretHex `json:"secret_share"`
	PublicKey   string    `json:"public_key"`
}

func signCommand() {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keysFile := fs.String("keys", "frost-keys.json", "Input file containing key packages")
	message := fs.String("message", "", "Message to sign")
	signers := fs.String("signers", "1,2", "Comma-separated list of signer identifiers (e.g., 1,2)")
	output := fs.String("output", "frost-signature.json", "Output file for signature")
	ciphersuiteFlag := addCiphersuiteFlag(fs)

	fs.Usage = func() {
		fmt.Println("Usage: frost sign [options]")
		fmt.Println()
		fmt.Println("Create a threshold signature")
		fmt.Println()
		fmt.Println("Options:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Supported Ciphersuites:")
		fmt.Println(getSupportedCiphersuites())
		fmt.Println()
		fmt.Println("Example:")
		fmt.Println("  frost sign --keys keys.json --message 'Hello World' --signers 1,2 --output sig.json")
		fmt.Println("  frost sign --keys keys.json --message 'Hello World' --ciphersuite ed25519 --signers 1,2")
	}

	if err := fs.Parse(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	if *message == "" {
		fmt.Fprintf(os.Stderr, "Error: message is required\n")
		fs.Usage()
		os.Exit(1)
	}

	signerIDs, err := parseSigners(*signers)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid signers: %v\n", err)
		os.Exit(1)
	}

	// Read key packages
	keysData, err := os.ReadFile(*keysFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading keys file: %v\n", err)
		os.Exit(1)
	}

	var keysInput struct {
		MinSigners     uint32             `json:"min_signers"`
		MaxSigners     uint32             `json:"max_signers"`
		GroupPublicKey string             `json:"group_public_key"`
		KeyPackages    []KeyPackageExport `json:"key_packages"`
	}

	if err := json.Unmarshal(keysData, &keysInput); err != nil {
		secmem.ZeroBytes(keysData)
		fmt.Fprintf(os.Stderr, "Error parsing keys file: %v\n", err)
		os.Exit(1)
	}
	secmem.ZeroBytes(keysData)

	suite := getCiphersuite(*ciphersuiteFlag)
	grp := suite.Group()

	// Parse group public key
	groupPubKeyBytes, err := hex.DecodeString(keysInput.GroupPublicKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error decoding group public key: %v\n", err)
		os.Exit(1)
	}
	groupPublicKey, err := grp.DeserializeElement(groupPubKeyBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error deserializing group public key: %v\n", err)
		os.Exit(1)
	}

	// Get signing key packages
	signingPackages := []frost.KeyPackage{}
	for _, signerID := range signerIDs {
		found := false
		for _, pkg := range keysInput.KeyPackages {
			if pkg.Identifier == signerID {
				secretBytes, err := pkg.SecretShare.decode()
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error decoding secret share: %v\n", err)
					os.Exit(1)
				}
				secret, err := grp.DeserializeScalar(secretBytes)
				secmem.ZeroBytes(secretBytes)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error deserializing secret share: %v\n", err)
					os.Exit(1)
				}

				pubKeyBytes, err := hex.DecodeString(pkg.PublicKey)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error decoding public key: %v\n", err)
					os.Exit(1)
				}
				pubKey, err := grp.DeserializeElement(pubKeyBytes)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error deserializing public key: %v\n", err)
					os.Exit(1)
				}

				signingPackages = append(signingPackages, frost.KeyPackage{
					Identifier:     frost.Identifier(pkg.Identifier),
					SecretShare:    secret,
					GroupPublicKey: pubKey,
				})
				found = true
				break
			}
		}
		if !found {
			fmt.Fprintf(os.Stderr, "Error: signer %d not found in key packages\n", signerID)
			os.Exit(1)
		}
	}

	// Round 1: Generate nonces and commitments
	participants := make([]signing.Participant, len(signingPackages))
	nonces := make([]frost.SigningNonces, len(signingPackages))
	commitments := make(frost.CommitmentList, len(signingPackages))

	for i, pkg := range signingPackages {
		participants[i] = signing.NewParticipant(pkg, suite)
		n, c, err := participants[i].RoundOne()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error in round one: %v\n", err)
			os.Exit(1)
		}
		nonces[i] = n
		commitments[i] = c
	}

	// Round 2: Create signature shares
	messageBytes := []byte(*message)
	signatureShares := make([]frost.SignatureShare, len(signingPackages))
	for i, participant := range participants {
		share, err := participant.RoundTwo(nonces[i], messageBytes, commitments)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error in round two: %v\n", err)
			os.Exit(1)
		}
		signatureShares[i] = share
		nonces[i].Zeroize()
	}

	// Aggregate signature
	aggregator := signing.NewAggregator(suite, keysInput.MinSigners)
	signature, err := aggregator.Aggregate(groupPublicKey, commitments, messageBytes, signatureShares)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error aggregating signature: %v\n", err)
		os.Exit(1)
	}

	// Save signature
	sigOutput := struct {
		Message   string `json:"message"`
		Signature string `json:"signature"`
		PublicKey string `json:"public_key"`
	}{
		Message:   *message,
		Signature: hex.EncodeToString(append(signature.R.Bytes(), signature.Z.Bytes()...)),
		PublicKey: hex.EncodeToString(groupPublicKey.Bytes()),
	}

	sigData, err := json.MarshalIndent(sigOutput, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling signature: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*output, sigData, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing signature file: %v\n", err)
		os.Exit(1)
	}

	// Scrub the hex-encoded secret shares held by the parsed keys input
	for i := range keysInput.KeyPackages {
		keysInput.KeyPackages[i].SecretShare.zero()
	}

	fmt.Printf("Signature created successfully\n")
	fmt.Printf("Message: %s\n", *message)
	fmt.Printf("Signature: %s\n", hex.EncodeToString(append(signature.R.Bytes(), signature.Z.Bytes()...)))
	fmt.Printf("Signature saved to: %s\n", *output)
}

func commitCommand() {
	fs := flag.NewFlagSet("commit", flag.ExitOnError)
	keysFile := fs.String("keys", "frost-keys.json", "Input file containing key packages")
	idFlag := fs.String("id", "", "Participant `identifier`, 1 to 65535")
	outputCommitment := fs.String("output", "", "Output file for commitment (default: commitment-{id}.json)")
	outputNonces := fs.String("nonces", "", "Output file for private nonces (default: nonces-{id}.json)")
	ciphersuiteFlag := addCiphersuiteFlag(fs)

	fs.Usage = func() {
		fmt.Println("Usage: frost commit [options]")
		fmt.Println()
		fmt.Println("Round 1: Generate nonce and commitment for distributed signing")
		fmt.Println()
		fmt.Println("Options:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Supported Ciphersuites:")
		fmt.Println(getSupportedCiphersuites())
		fmt.Println()
		fmt.Println("Example:")
		fmt.Println("  frost commit --keys keys.json --id 1")
		fmt.Println("  frost commit --keys keys.json --id 1 --ciphersuite ed25519")
	}

	if err := fs.Parse(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	participantID := readParticipantID(fs, *idFlag)

	// Set default output filenames if not provided
	if *outputCommitment == "" {
		*outputCommitment = fmt.Sprintf("commitment-%d.json", participantID)
	}
	if *outputNonces == "" {
		*outputNonces = fmt.Sprintf("nonces-%d.json", participantID)
	}

	// Read key packages
	keysData, err := os.ReadFile(*keysFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading keys file: %v\n", err)
		os.Exit(1)
	}

	var keysInput struct {
		MinSigners     uint32             `json:"min_signers"`
		MaxSigners     uint32             `json:"max_signers"`
		GroupPublicKey string             `json:"group_public_key"`
		KeyPackages    []KeyPackageExport `json:"key_packages"`
	}

	if err := json.Unmarshal(keysData, &keysInput); err != nil {
		secmem.ZeroBytes(keysData)
		fmt.Fprintf(os.Stderr, "Error parsing keys file: %v\n", err)
		os.Exit(1)
	}
	secmem.ZeroBytes(keysData)

	suite := getCiphersuite(*ciphersuiteFlag)
	grp := suite.Group()

	// Find the participant's key package
	var keyPackage *frost.KeyPackage
	for _, pkg := range keysInput.KeyPackages {
		if pkg.Identifier == participantID {
			secretBytes, err := pkg.SecretShare.decode()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error decoding secret share: %v\n", err)
				os.Exit(1)
			}
			secret, err := grp.DeserializeScalar(secretBytes)
			secmem.ZeroBytes(secretBytes)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error deserializing secret share: %v\n", err)
				os.Exit(1)
			}

			pubKeyBytes, err := hex.DecodeString(pkg.PublicKey)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error decoding public key: %v\n", err)
				os.Exit(1)
			}
			pubKey, err := grp.DeserializeElement(pubKeyBytes)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error deserializing public key: %v\n", err)
				os.Exit(1)
			}

			keyPackage = &frost.KeyPackage{
				Identifier:     frost.Identifier(pkg.Identifier),
				SecretShare:    secret,
				GroupPublicKey: pubKey,
			}
			break
		}
	}

	if keyPackage == nil {
		fmt.Fprintf(os.Stderr, "Error: participant %d not found in key packages\n", participantID)
		os.Exit(1)
	}

	// Generate nonces and commitment
	participant := signing.NewParticipant(*keyPackage, suite)
	nonces, commitment, err := participant.RoundOne()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating nonces and commitment: %v\n", err)
		os.Exit(1)
	}

	// Encode the commitment for sharing
	commitmentOutput := struct {
		Identifier        uint16 `json:"identifier"`
		HidingCommitment  string `json:"hiding_commitment"`
		BindingCommitment string `json:"binding_commitment"`
	}{
		Identifier:        safeUint32ToUint16(uint32(commitment.Identifier)),
		HidingCommitment:  hex.EncodeToString(commitment.HidingNonceCommitment.Bytes()),
		BindingCommitment: hex.EncodeToString(commitment.BindingNonceCommitment.Bytes()),
	}

	commitmentData, err := json.MarshalIndent(commitmentOutput, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling commitment: %v\n", err)
		os.Exit(1)
	}

	// Save private nonces (keep secret!) before the commitment, so that a
	// commitment is never published without the nonces that belong to it.
	hidingNonceBytes := nonces.HidingNonce.Bytes()
	bindingNonceBytes := nonces.BindingNonce.Bytes()
	noncesOutput := struct {
		Identifier   uint16    `json:"identifier"`
		HidingNonce  secretHex `json:"hiding_nonce"`
		BindingNonce secretHex `json:"binding_nonce"`
	}{
		Identifier:   participantID,
		HidingNonce:  newSecretHex(hidingNonceBytes),
		BindingNonce: newSecretHex(bindingNonceBytes),
	}
	secmem.ZeroBytes(hidingNonceBytes)
	secmem.ZeroBytes(bindingNonceBytes)

	noncesData, err := json.MarshalIndent(noncesOutput, "", "  ")

	// Scrub the hex-encoded nonces held by the output struct
	noncesOutput.HidingNonce.zero()
	noncesOutput.BindingNonce.zero()

	// Scrub the hex-encoded secret shares held by the parsed keys input
	for i := range keysInput.KeyPackages {
		keysInput.KeyPackages[i].SecretShare.zero()
	}

	if err != nil {
		secmem.ZeroBytes(noncesData)
		fmt.Fprintf(os.Stderr, "Error marshaling nonces: %v\n", err)
		os.Exit(1)
	}

	err = writeCommitFiles(*outputNonces, *outputCommitment, noncesData, commitmentData)
	secmem.ZeroBytes(noncesData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Round 1 completed for participant %d\n", participantID)
	fmt.Printf("Commitment saved to: %s (share with coordinator)\n", *outputCommitment)
	fmt.Printf("Nonces saved to: %s (keep private!)\n", *outputNonces)
}

func signShareCommand() {
	fs := flag.NewFlagSet("sign-share", flag.ExitOnError)
	keysFile := fs.String("keys", "frost-keys.json", "Input file containing key packages")
	idFlag := fs.String("id", "", "Participant `identifier`, 1 to 65535")
	noncesFile := fs.String("nonces", "", "Input file containing private nonces (default: nonces-{id}.json)")
	commitmentsFile := fs.String("commitments", "commitments.json", "Input file containing all commitments")
	message := fs.String("message", "", "Message to sign")
	output := fs.String("output", "", "Output file for signature share (default: share-{id}.json)")
	ciphersuiteFlag := addCiphersuiteFlag(fs)

	fs.Usage = func() {
		fmt.Println("Usage: frost sign-share [options]")
		fmt.Println()
		fmt.Println("Round 2: Create signature share for distributed signing")
		fmt.Println()
		fmt.Println("Options:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Supported Ciphersuites:")
		fmt.Println(getSupportedCiphersuites())
		fmt.Println()
		fmt.Println("Example:")
		fmt.Println("  frost sign-share --keys keys.json --id 1 --commitments commitments.json --message 'Hello World'")
		fmt.Println("  frost sign-share --keys keys.json --id 1 --ciphersuite ed25519 --commitments commitments.json --message 'Hello World'")
	}

	if err := fs.Parse(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	participantID := readParticipantID(fs, *idFlag)

	if *message == "" {
		fmt.Fprintf(os.Stderr, "Error: message is required\n")
		fs.Usage()
		os.Exit(1)
	}

	// Set default filenames if not provided
	if *noncesFile == "" {
		*noncesFile = fmt.Sprintf("nonces-%d.json", participantID)
	}
	if *output == "" {
		*output = fmt.Sprintf("share-%d.json", participantID)
	}

	suite := getCiphersuite(*ciphersuiteFlag)
	grp := suite.Group()

	// Read key packages
	keysData, err := os.ReadFile(*keysFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading keys file: %v\n", err)
		os.Exit(1)
	}

	var keysInput struct {
		MinSigners     uint32             `json:"min_signers"`
		MaxSigners     uint32             `json:"max_signers"`
		GroupPublicKey string             `json:"group_public_key"`
		KeyPackages    []KeyPackageExport `json:"key_packages"`
	}

	if err := json.Unmarshal(keysData, &keysInput); err != nil {
		secmem.ZeroBytes(keysData)
		fmt.Fprintf(os.Stderr, "Error parsing keys file: %v\n", err)
		os.Exit(1)
	}
	secmem.ZeroBytes(keysData)

	// Find participant's key package
	var keyPackage *frost.KeyPackage
	for _, pkg := range keysInput.KeyPackages {
		if pkg.Identifier == participantID {
			secretBytes, err := pkg.SecretShare.decode()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error decoding secret share: %v\n", err)
				os.Exit(1)
			}
			secret, err := grp.DeserializeScalar(secretBytes)
			secmem.ZeroBytes(secretBytes)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error deserializing secret share: %v\n", err)
				os.Exit(1)
			}

			pubKeyBytes, err := hex.DecodeString(pkg.PublicKey)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error decoding public key: %v\n", err)
				os.Exit(1)
			}
			pubKey, err := grp.DeserializeElement(pubKeyBytes)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error deserializing public key: %v\n", err)
				os.Exit(1)
			}

			keyPackage = &frost.KeyPackage{
				Identifier:     frost.Identifier(pkg.Identifier),
				SecretShare:    secret,
				GroupPublicKey: pubKey,
			}
			break
		}
	}

	if keyPackage == nil {
		fmt.Fprintf(os.Stderr, "Error: participant %d not found in key packages\n", participantID)
		os.Exit(1)
	}

	// Read private nonces
	noncesData, err := os.ReadFile(*noncesFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading nonces file: %v\n", err)
		os.Exit(1)
	}

	var noncesInput struct {
		Identifier   uint16    `json:"identifier"`
		HidingNonce  secretHex `json:"hiding_nonce"`
		BindingNonce secretHex `json:"binding_nonce"`
	}

	if err := json.Unmarshal(noncesData, &noncesInput); err != nil {
		secmem.ZeroBytes(noncesData)
		fmt.Fprintf(os.Stderr, "Error parsing nonces file: %v\n", err)
		os.Exit(1)
	}
	secmem.ZeroBytes(noncesData)

	hidingNonceBytes, err := noncesInput.HidingNonce.decode()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error decoding hiding nonce: %v\n", err)
		os.Exit(1)
	}
	hidingNonce, err := grp.DeserializeScalar(hidingNonceBytes)
	secmem.ZeroBytes(hidingNonceBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error deserializing hiding nonce: %v\n", err)
		os.Exit(1)
	}

	bindingNonceBytes, err := noncesInput.BindingNonce.decode()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error decoding binding nonce: %v\n", err)
		os.Exit(1)
	}
	bindingNonce, err := grp.DeserializeScalar(bindingNonceBytes)
	secmem.ZeroBytes(bindingNonceBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error deserializing binding nonce: %v\n", err)
		os.Exit(1)
	}

	nonces := frost.SigningNonces{
		HidingNonce:  hidingNonce,
		BindingNonce: bindingNonce,
	}

	// Read commitments from all participants
	commitmentsData, err := os.ReadFile(*commitmentsFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading commitments file: %v\n", err)
		os.Exit(1)
	}

	var commitmentsInput []struct {
		Identifier        uint16 `json:"identifier"`
		HidingCommitment  string `json:"hiding_commitment"`
		BindingCommitment string `json:"binding_commitment"`
	}

	if err := json.Unmarshal(commitmentsData, &commitmentsInput); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing commitments file: %v\n", err)
		os.Exit(1)
	}

	commitments := make(frost.CommitmentList, len(commitmentsInput))
	for i, c := range commitmentsInput {
		hidingCommBytes, err := hex.DecodeString(c.HidingCommitment)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error decoding hiding commitment: %v\n", err)
			os.Exit(1)
		}
		hidingComm, err := grp.DeserializeElement(hidingCommBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error deserializing hiding commitment: %v\n", err)
			os.Exit(1)
		}

		bindingCommBytes, err := hex.DecodeString(c.BindingCommitment)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error decoding binding commitment: %v\n", err)
			os.Exit(1)
		}
		bindingComm, err := grp.DeserializeElement(bindingCommBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error deserializing binding commitment: %v\n", err)
			os.Exit(1)
		}

		commitments[i] = frost.SigningCommitments{
			Identifier:             frost.Identifier(c.Identifier),
			HidingNonceCommitment:  hidingComm,
			BindingNonceCommitment: bindingComm,
		}
	}

	// Create signature share
	participant := signing.NewParticipant(*keyPackage, suite)
	messageBytes := []byte(*message)
	signatureShare, err := participant.RoundTwo(nonces, messageBytes, commitments)
	nonces.Zeroize()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating signature share: %v\n", err)
		os.Exit(1)
	}

	// Save signature share
	shareOutput := struct {
		Identifier uint16 `json:"identifier"`
		Share      string `json:"share"`
	}{
		Identifier: safeUint32ToUint16(uint32(signatureShare.Identifier)),
		Share:      hex.EncodeToString(signatureShare.SignatureShare.Bytes()),
	}

	shareData, err := json.MarshalIndent(shareOutput, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling signature share: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*output, shareData, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing signature share file: %v\n", err)
		os.Exit(1)
	}

	// Scrub the hex-encoded secret shares held by the parsed keys input
	for i := range keysInput.KeyPackages {
		keysInput.KeyPackages[i].SecretShare.zero()
	}

	// Scrub the hex-encoded nonces held by the parsed nonces input
	noncesInput.HidingNonce.zero()
	noncesInput.BindingNonce.zero()

	fmt.Printf("Round 2 completed for participant %d\n", participantID)
	fmt.Printf("Signature share saved to: %s\n", *output)
}

func aggregateCommand() {
	fs := flag.NewFlagSet("aggregate", flag.ExitOnError)
	keysFile := fs.String("keys", "frost-keys.json", "Input file containing key packages")
	commitmentsFile := fs.String("commitments", "commitments.json", "Input file containing all commitments")
	sharesFile := fs.String("shares", "shares.json", "Input file containing all signature shares")
	message := fs.String("message", "", "Message that was signed")
	output := fs.String("output", "frost-signature.json", "Output file for final signature")
	ciphersuiteFlag := addCiphersuiteFlag(fs)

	fs.Usage = func() {
		fmt.Println("Usage: frost aggregate [options]")
		fmt.Println()
		fmt.Println("Aggregate signature shares into final signature")
		fmt.Println()
		fmt.Println("Options:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Supported Ciphersuites:")
		fmt.Println(getSupportedCiphersuites())
		fmt.Println()
		fmt.Println("Example:")
		fmt.Println("  frost aggregate --keys keys.json --commitments commitments.json --shares shares.json --message 'Hello World'")
		fmt.Println("  frost aggregate --keys keys.json --ciphersuite ed25519 --commitments commitments.json --shares shares.json --message 'Hello World'")
	}

	if err := fs.Parse(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	if *message == "" {
		fmt.Fprintf(os.Stderr, "Error: message is required\n")
		fs.Usage()
		os.Exit(1)
	}

	suite := getCiphersuite(*ciphersuiteFlag)
	grp := suite.Group()

	// Read key packages
	keysData, err := os.ReadFile(*keysFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading keys file: %v\n", err)
		os.Exit(1)
	}

	var keysInput struct {
		MinSigners     uint32             `json:"min_signers"`
		MaxSigners     uint32             `json:"max_signers"`
		GroupPublicKey string             `json:"group_public_key"`
		KeyPackages    []KeyPackageExport `json:"key_packages"`
	}

	if err := json.Unmarshal(keysData, &keysInput); err != nil {
		secmem.ZeroBytes(keysData)
		fmt.Fprintf(os.Stderr, "Error parsing keys file: %v\n", err)
		os.Exit(1)
	}
	secmem.ZeroBytes(keysData)

	// Parse group public key
	groupPubKeyBytes, err := hex.DecodeString(keysInput.GroupPublicKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error decoding group public key: %v\n", err)
		os.Exit(1)
	}
	groupPublicKey, err := grp.DeserializeElement(groupPubKeyBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error deserializing group public key: %v\n", err)
		os.Exit(1)
	}

	// Read commitments
	commitmentsData, err := os.ReadFile(*commitmentsFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading commitments file: %v\n", err)
		os.Exit(1)
	}

	var commitmentsInput []struct {
		Identifier        uint16 `json:"identifier"`
		HidingCommitment  string `json:"hiding_commitment"`
		BindingCommitment string `json:"binding_commitment"`
	}

	if err := json.Unmarshal(commitmentsData, &commitmentsInput); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing commitments file: %v\n", err)
		os.Exit(1)
	}

	commitments := make(frost.CommitmentList, len(commitmentsInput))
	for i, c := range commitmentsInput {
		hidingCommBytes, err := hex.DecodeString(c.HidingCommitment)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error decoding hiding commitment: %v\n", err)
			os.Exit(1)
		}
		hidingComm, err := grp.DeserializeElement(hidingCommBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error deserializing hiding commitment: %v\n", err)
			os.Exit(1)
		}

		bindingCommBytes, err := hex.DecodeString(c.BindingCommitment)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error decoding binding commitment: %v\n", err)
			os.Exit(1)
		}
		bindingComm, err := grp.DeserializeElement(bindingCommBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error deserializing binding commitment: %v\n", err)
			os.Exit(1)
		}

		commitments[i] = frost.SigningCommitments{
			Identifier:             frost.Identifier(c.Identifier),
			HidingNonceCommitment:  hidingComm,
			BindingNonceCommitment: bindingComm,
		}
	}

	// Read signature shares
	sharesData, err := os.ReadFile(*sharesFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading shares file: %v\n", err)
		os.Exit(1)
	}

	var sharesInput []struct {
		Identifier uint16 `json:"identifier"`
		Share      string `json:"share"`
	}

	if err := json.Unmarshal(sharesData, &sharesInput); err != nil {
		secmem.ZeroBytes(sharesData)
		fmt.Fprintf(os.Stderr, "Error parsing shares file: %v\n", err)
		os.Exit(1)
	}
	secmem.ZeroBytes(sharesData)

	signatureShares := make([]frost.SignatureShare, len(sharesInput))
	for i, s := range sharesInput {
		shareBytes, err := hex.DecodeString(s.Share)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error decoding signature share: %v\n", err)
			os.Exit(1)
		}
		share, err := grp.DeserializeScalar(shareBytes)
		secmem.ZeroBytes(shareBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error deserializing signature share: %v\n", err)
			os.Exit(1)
		}

		signatureShares[i] = frost.SignatureShare{
			Identifier:     frost.Identifier(s.Identifier),
			SignatureShare: share,
		}
	}

	// Aggregate signature
	aggregator := signing.NewAggregator(suite, keysInput.MinSigners)
	messageBytes := []byte(*message)
	signature, err := aggregator.Aggregate(groupPublicKey, commitments, messageBytes, signatureShares)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error aggregating signature: %v\n", err)
		os.Exit(1)
	}

	// Save final signature
	sigOutput := struct {
		Message   string `json:"message"`
		Signature string `json:"signature"`
		PublicKey string `json:"public_key"`
	}{
		Message:   *message,
		Signature: hex.EncodeToString(append(signature.R.Bytes(), signature.Z.Bytes()...)),
		PublicKey: hex.EncodeToString(groupPublicKey.Bytes()),
	}

	sigData, err := json.MarshalIndent(sigOutput, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling signature: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*output, sigData, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing signature file: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Signature aggregation completed successfully\n")
	fmt.Printf("Message: %s\n", *message)
	fmt.Printf("Signature: %s\n", hex.EncodeToString(append(signature.R.Bytes(), signature.Z.Bytes()...)))
	fmt.Printf("Signature saved to: %s\n", *output)
}

func verifyCommand() {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	sigFile := fs.String("signature", "frost-signature.json", "Input file containing signature")
	ciphersuiteFlag := addCiphersuiteFlag(fs)

	fs.Usage = func() {
		fmt.Println("Usage: frost verify [options]")
		fmt.Println()
		fmt.Println("Verify a threshold signature")
		fmt.Println()
		fmt.Println("Options:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Supported Ciphersuites:")
		fmt.Println(getSupportedCiphersuites())
		fmt.Println()
		fmt.Println("Example:")
		fmt.Println("  frost verify --signature sig.json")
		fmt.Println("  frost verify --signature sig.json --ciphersuite ed25519")
	}

	if err := fs.Parse(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	// Read signature file
	sigData, err := os.ReadFile(*sigFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading signature file: %v\n", err)
		os.Exit(1)
	}

	var sigInput struct {
		Message   string `json:"message"`
		Signature string `json:"signature"`
		PublicKey string `json:"public_key"`
	}

	if err := json.Unmarshal(sigData, &sigInput); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing signature file: %v\n", err)
		os.Exit(1)
	}

	suite := getCiphersuite(*ciphersuiteFlag)
	grp := suite.Group()

	// Parse public key
	pubKeyBytes, err := hex.DecodeString(sigInput.PublicKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error decoding public key: %v\n", err)
		os.Exit(1)
	}
	publicKey, err := grp.DeserializeElement(pubKeyBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error deserializing public key: %v\n", err)
		os.Exit(1)
	}

	// Parse signature
	sigBytes, err := hex.DecodeString(sigInput.Signature)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error decoding signature: %v\n", err)
		os.Exit(1)
	}

	// Verify
	messageBytes := []byte(sigInput.Message)
	err = suite.VerifySignature(messageBytes, sigBytes, publicKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Signature verification FAILED: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Signature verification SUCCEEDED\n")
	fmt.Printf("Message: %s\n", sigInput.Message)
	fmt.Printf("Signature: %s\n", sigInput.Signature)
}

func collectCommitmentsCommand() {
	fs := flag.NewFlagSet("collect-commitments", flag.ExitOnError)
	output := fs.String("output", "commitments.json", "Output file for combined commitments")
	pattern := fs.String("pattern", "commitment-*.json", "File pattern to match")

	fs.Usage = func() {
		fmt.Println("Usage: frost collect-commitments [options]")
		fmt.Println()
		fmt.Println("Collect all commitment files into a single JSON array")
		fmt.Println()
		fmt.Println("Options:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Example:")
		fmt.Println("  frost collect-commitments --output commitments.json")
	}

	if err := fs.Parse(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	// Find all commitment files
	matches, err := filepath.Glob(*pattern)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error finding commitment files: %v\n", err)
		os.Exit(1)
	}

	if len(matches) == 0 {
		fmt.Fprintf(os.Stderr, "No commitment files found matching pattern: %s\n", *pattern)
		os.Exit(1)
	}

	// Collect all commitments
	var allCommitments []map[string]interface{}
	for _, file := range matches {
		//nolint:gosec // CLI intentionally reads user-specified files
		data, err := os.ReadFile(file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", file, err)
			os.Exit(1)
		}

		var commitment map[string]interface{}
		if err := json.Unmarshal(data, &commitment); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing %s: %v\n", file, err)
			os.Exit(1)
		}

		allCommitments = append(allCommitments, commitment)
	}

	// Write combined file
	combinedData, err := json.MarshalIndent(allCommitments, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling commitments: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*output, combinedData, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing output file: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Collected %d commitments from files:\n", len(matches))
	for _, file := range matches {
		fmt.Printf("  - %s\n", file)
	}
	fmt.Printf("Combined commitments saved to: %s\n", *output)
}

func collectSharesCommand() {
	fs := flag.NewFlagSet("collect-shares", flag.ExitOnError)
	output := fs.String("output", "shares.json", "Output file for combined shares")
	pattern := fs.String("pattern", "share-*.json", "File pattern to match")

	fs.Usage = func() {
		fmt.Println("Usage: frost collect-shares [options]")
		fmt.Println()
		fmt.Println("Collect all signature share files into a single JSON array")
		fmt.Println()
		fmt.Println("Options:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Example:")
		fmt.Println("  frost collect-shares --output shares.json")
	}

	if err := fs.Parse(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	// Find all share files
	matches, err := filepath.Glob(*pattern)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error finding share files: %v\n", err)
		os.Exit(1)
	}

	if len(matches) == 0 {
		fmt.Fprintf(os.Stderr, "No share files found matching pattern: %s\n", *pattern)
		os.Exit(1)
	}

	// Collect all shares
	var allShares []map[string]interface{}
	for _, file := range matches {
		//nolint:gosec // CLI intentionally reads user-specified files
		data, err := os.ReadFile(file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", file, err)
			os.Exit(1)
		}

		var share map[string]interface{}
		if err := json.Unmarshal(data, &share); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing %s: %v\n", file, err)
			os.Exit(1)
		}

		allShares = append(allShares, share)
	}

	// Write combined file
	combinedData, err := json.MarshalIndent(allShares, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling shares: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*output, combinedData, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing output file: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Collected %d signature shares from files:\n", len(matches))
	for _, file := range matches {
		fmt.Printf("  - %s\n", file)
	}
	fmt.Printf("Combined shares saved to: %s\n", *output)
}
