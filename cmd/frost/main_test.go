package main

import (
	"bytes"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/suites"
)

// subprocessEnv marks the re-executed child in the tests that need to observe
// os.Exit, which cannot be done in-process.
const subprocessEnv = "FROST_TEST_SUBPROCESS"

// runSelfTest re-executes this test binary with only the named test enabled,
// with extra environment applied. It is how the os.Exit paths get asserted.
func runSelfTest(t *testing.T, testName string, extraEnv ...string) (string, int) {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+testName+"$", "-test.v")
	cmd.Env = append(os.Environ(), subprocessEnv+"=1")
	cmd.Env = append(cmd.Env, extraEnv...)

	out, err := cmd.CombinedOutput()
	code := 0
	var exitErr *exec.ExitError
	if err != nil {
		if !asExitError(err, &exitErr) {
			t.Fatalf("running child: %v (output: %s)", err, out)
		}
		code = exitErr.ExitCode()
	}
	return string(out), code
}

func asExitError(err error, target **exec.ExitError) bool {
	e, ok := err.(*exec.ExitError)
	if ok {
		*target = e
	}
	return ok
}

func TestGetCiphersuite_ResolvesNames(t *testing.T) {
	tests := []struct {
		name string
		want ciphersuite.CiphersuiteID
	}{
		{"p256", ciphersuite.P256SHA256},
		{"p256-sha256", ciphersuite.P256SHA256},
		{"FROST-P256-SHA256-v1", ciphersuite.P256SHA256},
		{"ristretto255", ciphersuite.Ristretto255SHA512},
		{"ed25519", ciphersuite.Ed25519SHA512},
		{"ed448", ciphersuite.Ed448SHAKE256},
		{"secp256k1", ciphersuite.Secp256k1SHA256},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if fips140.Enforced() && !suites.FIPSSelectable(tt.want) {
				t.Skip("refused under fips140=only; covered by TestGetCiphersuite_ExitsOnUnapprovedSuiteUnderFIPS")
			}
			if got := getCiphersuite(tt.name).ID(); got != string(tt.want) {
				t.Errorf("getCiphersuite(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}

// TestGetCiphersuite_OmittedFlagUsesRuntimeDefault is the assertion behind the
// flag default change: the empty string a subcommand now starts with has to
// land on the library default, and that default has to follow the runtime.
func TestGetCiphersuite_OmittedFlagUsesRuntimeDefault(t *testing.T) {
	want := ciphersuite.Ristretto255SHA512
	if fips140.Enabled() {
		want = ciphersuite.P256SHA256
	}
	if got := getCiphersuite("").ID(); got != string(want) {
		t.Errorf("getCiphersuite(\"\") = %q, want %q (fips140.Enabled() = %t)", got, want, fips140.Enabled())
	}
}

// TestGetCiphersuite_DefaultIsP256UnderFIPS runs the check in a child process under GODEBUG=fips140=only.
func TestGetCiphersuite_DefaultIsP256UnderFIPS(t *testing.T) {
	if os.Getenv(subprocessEnv) == "1" {
		if !fips140.Enabled() {
			t.Fatal("child was expected to run with the FIPS module active")
		}
		if got := getCiphersuite("").ID(); got != string(ciphersuite.P256SHA256) {
			t.Fatalf("under FIPS, an omitted --ciphersuite resolved to %q", got)
		}
		return
	}

	out, code := runSelfTest(t, "TestGetCiphersuite_DefaultIsP256UnderFIPS", "GODEBUG=fips140=only")
	if code != 0 {
		t.Errorf("child exited %d; output:\n%s", code, out)
	}
}

func TestGetCiphersuite_ExitsOnUnknownName(t *testing.T) {
	if os.Getenv(subprocessEnv) == "1" {
		// Must not return: a typo used to warn and carry on with ristretto255.
		getCiphersuite("p-256")
		t.Fatal("getCiphersuite returned for an unknown name instead of exiting")
	}

	out, code := runSelfTest(t, "TestGetCiphersuite_ExitsOnUnknownName")
	if code != 1 {
		t.Errorf("exit code = %d, want 1; output:\n%s", code, out)
	}
	if !strings.Contains(out, "unknown ciphersuite") {
		t.Errorf("stderr did not name the failure; output:\n%s", out)
	}
	if !strings.Contains(out, "p-256") {
		t.Errorf("stderr did not echo the rejected value; output:\n%s", out)
	}
	if !strings.Contains(out, "Supported ciphersuites:") {
		t.Errorf("stderr did not list the accepted values; output:\n%s", out)
	}
}

func TestGetCiphersuite_ExitsOnUnapprovedSuiteUnderFIPS(t *testing.T) {
	if os.Getenv(subprocessEnv) == "1" {
		getCiphersuite("ristretto255")
		t.Fatal("getCiphersuite returned an unapproved suite under fips140=only")
	}

	out, code := runSelfTest(t, "TestGetCiphersuite_ExitsOnUnapprovedSuiteUnderFIPS", "GODEBUG=fips140=only")
	if code != 1 {
		t.Errorf("exit code = %d, want 1; output:\n%s", code, out)
	}
	if !strings.Contains(out, "not selectable under FIPS 140-3 enforcement") {
		t.Errorf("stderr did not give the FIPS reason; output:\n%s", out)
	}
}

// TestAddCiphersuiteFlag_DefaultIsEmpty pins the default to "", which asks the library.
func TestAddCiphersuiteFlag_DefaultIsEmpty(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	value := addCiphersuiteFlag(fs)

	if err := fs.Parse(nil); err != nil {
		t.Fatalf("parsing no arguments: %v", err)
	}
	if *value != "" {
		t.Errorf("default = %q, want the empty string", *value)
	}

	f := fs.Lookup("ciphersuite")
	if f == nil {
		t.Fatal("the flag is not named \"ciphersuite\"")
	}
	if f.DefValue != "" {
		t.Errorf("DefValue = %q, want the empty string", f.DefValue)
	}
}

func TestAddCiphersuiteFlag_ParsesAValue(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	value := addCiphersuiteFlag(fs)

	if err := fs.Parse([]string{"--ciphersuite", "p256"}); err != nil {
		t.Fatalf("parsing: %v", err)
	}
	if *value != "p256" {
		t.Errorf("parsed %q, want \"p256\"", *value)
	}
}

// TestEverySubcommandUsesTheSharedFlag checks that the helper is the only place the flag is declared.
func TestEverySubcommandUsesTheSharedFlag(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("reading main.go: %v", err)
	}

	raw := regexp.MustCompile(`fs\.String\("ciphersuite"`)
	if got := len(raw.FindAll(source, -1)); got != 1 {
		t.Errorf("found %d raw --ciphersuite declarations, want exactly 1 (inside addCiphersuiteFlag)", got)
	}

	// Every subcommand that resolves a suite must have obtained its flag from
	// the helper, so the counts have to agree.
	uses := len(regexp.MustCompile(`addCiphersuiteFlag\(fs\)`).FindAll(source, -1))
	resolves := len(regexp.MustCompile(`getCiphersuite\(\*ciphersuiteFlag\)`).FindAll(source, -1))
	if uses != resolves {
		t.Errorf("%d subcommands declare the flag but %d resolve it", uses, resolves)
	}
	if uses == 0 {
		t.Error("no subcommand declares the flag; the guard would pass vacuously")
	}
}

func TestGetSupportedCiphersuites(t *testing.T) {
	got := getSupportedCiphersuites()

	for _, id := range suites.List() {
		if !strings.Contains(got, suites.ShortName(id)) {
			t.Errorf("help text omits %q", suites.ShortName(id))
		}
		if !strings.Contains(got, string(id)) {
			t.Errorf("help text omits the identifier %q", id)
		}
	}

	if !strings.Contains(got, "[FIPS-selectable]") {
		t.Error("help text does not mark the FIPS-selectable suite")
	}
	// The label must claim selectability only. FROST is not an approved
	// signature scheme, so any "approved" wording here would be false.
	if strings.Contains(got, "approved") {
		t.Errorf("help text claims FIPS approval:\n%s", got)
	}

	if lines := strings.Split(got, "\n"); len(lines) != len(suites.List()) {
		t.Errorf("help text has %d lines for %d suites", len(lines), len(suites.List()))
	}
	if !strings.Contains(got, "[default]") {
		t.Error("help text does not mark the runtime default")
	}
}

// commandArgsEnv carries the JSON-encoded command line to the re-executed child.
const commandArgsEnv = "FROST_TEST_ARGS"

// runFrost runs the command with args in a child process and returns its output and exit code.
func runFrost(t *testing.T, args ...string) (string, int) {
	t.Helper()

	encoded, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("encoding arguments: %v", err)
	}
	return runSelfTest(t, "TestRun_Version", commandArgsEnv+"="+string(encoded))
}

// mustRunFrost runs the command and fails the test unless it exits 0.
func mustRunFrost(t *testing.T, args ...string) string {
	t.Helper()

	out, code := runFrost(t, args...)
	if code != 0 {
		t.Fatalf("frost %s exited %d; output:\n%s", strings.Join(args, " "), code, out)
	}
	return out
}

// assertRefused checks that the command exited 1 with an error and without a panic.
func assertRefused(t *testing.T, out string, code int) {
	t.Helper()

	if code != 1 {
		t.Errorf("exit code = %d, want 1; output:\n%s", code, out)
	}
	if strings.Contains(out, "panic") {
		t.Errorf("the command panicked; output:\n%s", out)
	}
	if !strings.Contains(out, "Error") {
		t.Errorf("the output has no error; output:\n%s", out)
	}
}

func assertNoFile(t *testing.T, path string) {
	t.Helper()

	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s was left behind (stat error: %v)", filepath.Base(path), err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", filepath.Base(path), err)
	}
	return data
}

// generateKeys writes a threshold-of-threshold key file into dir and returns its path.
func generateKeys(t *testing.T, dir, threshold string) string {
	t.Helper()

	keys := filepath.Join(dir, "keys.json")
	mustRunFrost(t, "keygen", "--min", threshold, "--max", threshold, "--output", keys)
	return keys
}

// TestRun_Version is also the child entry point of runFrost: with the
// subprocess marker set it runs the command line it was given.
func TestRun_Version(t *testing.T) {
	if os.Getenv(subprocessEnv) == "1" {
		var args []string
		if err := json.Unmarshal([]byte(os.Getenv(commandArgsEnv)), &args); err != nil {
			t.Fatalf("decoding arguments: %v", err)
		}
		os.Args = append([]string{"frost"}, args...)
		if code := run(); code != 0 {
			os.Exit(code)
		}
		return
	}

	if out := mustRunFrost(t, "version"); !strings.Contains(out, Version) {
		t.Errorf("output does not name version %q; output:\n%s", Version, out)
	}
}

func TestSign_UsesEverySigner(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keys := generateKeys(t, dir, "3")

	for _, signers := range []string{"1,2,3", "1, 2, 3", "1,3,2", "3,2,1"} {
		t.Run(signers, func(t *testing.T) {
			t.Parallel()

			sig := filepath.Join(t.TempDir(), "sig.json")
			mustRunFrost(t, "sign", "--keys", keys, "--message", "hello", "--signers", signers, "--output", sig)
			if out := mustRunFrost(t, "verify", "--signature", sig); !strings.Contains(out, "SUCCEEDED") {
				t.Errorf("the signature did not verify; output:\n%s", out)
			}
		})
	}
}

func TestSign_RefusesBadSigners(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for _, signers := range []string{
		"", ",", "1,,3", "1,2,", "1,x", "1,2x", "1,2,x", "1,1", "1,2,1", "0,1", "-1,2", "1,65536", "1,70000",
		"1,99999999999999999999999",
	} {
		t.Run(signers, func(t *testing.T) {
			t.Parallel()

			sig := filepath.Join(t.TempDir(), "sig.json")
			out, code := runFrost(t, "sign", "--keys", keys, "--message", "hello", "--signers", signers, "--output", sig)
			assertRefused(t, out, code)
			if !strings.Contains(out, "signers") {
				t.Errorf("the error does not name the flag; output:\n%s", out)
			}
			assertNoFile(t, sig)
		})
	}
}

func TestParticipantID_RefusesOutOfRange(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for _, id := range []string{"", "0", "-1", "x", "65536", "70000", "99999999999999999999999"} {
		t.Run("commit "+id, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			commitment := filepath.Join(dir, "commitment.json")
			nonces := filepath.Join(dir, "nonces.json")
			out, code := runFrost(t, "commit", "--keys", keys, "--id", id, "--output", commitment, "--nonces", nonces)
			assertRefused(t, out, code)
			assertNoFile(t, commitment)
			assertNoFile(t, nonces)
		})
		t.Run("sign-share "+id, func(t *testing.T) {
			t.Parallel()

			share := filepath.Join(t.TempDir(), "share.json")
			out, code := runFrost(t, "sign-share", "--keys", keys, "--id", id, "--message", "hello", "--output", share)
			assertRefused(t, out, code)
			assertNoFile(t, share)
		})
	}
}

func TestCommit_NoncesWriteFailureLeavesNoCommitment(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keys := generateKeys(t, dir, "2")
	commitment := filepath.Join(dir, "commitment-1.json")

	out, code := runFrost(t, "commit", "--keys", keys, "--id", "1",
		"--output", commitment, "--nonces", filepath.Join(dir, "missing", "nonces-1.json"))
	assertRefused(t, out, code)
	assertNoFile(t, commitment)
}

func TestCommit_CommitmentWriteFailureLeavesNoNonces(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keys := generateKeys(t, dir, "2")
	nonces := filepath.Join(dir, "nonces-1.json")

	out, code := runFrost(t, "commit", "--keys", keys, "--id", "1",
		"--output", filepath.Join(dir, "missing", "commitment-1.json"), "--nonces", nonces)
	assertRefused(t, out, code)
	if !strings.Contains(out, "commitment file") {
		t.Errorf("the error does not name the commitment file; output:\n%s", out)
	}
	assertNoFile(t, nonces)
}

func TestCommit_WritesBothFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keys := generateKeys(t, dir, "2")
	commitment := filepath.Join(dir, "commitment-1.json")
	nonces := filepath.Join(dir, "nonces-1.json")

	// The second run has its own nonces file and replaces the old commitment.
	for _, nonces := range []string{nonces, filepath.Join(dir, "nonces-1b.json")} {
		mustRunFrost(t, "commit", "--keys", keys, "--id", "1", "--output", commitment, "--nonces", nonces)
		for _, path := range []string{commitment, nonces} {
			if !json.Valid(readFile(t, path)) {
				t.Errorf("%s is not valid JSON", filepath.Base(path))
			}
		}
	}
}

func TestCommit_RetryKeepsEarlierRound(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for name, retryOutput := range map[string]string{
		"same commitment path":       "commitment-1.json",
		"unwritable commitment path": filepath.Join("missing", "commitment-1.json"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			commitment := filepath.Join(dir, "commitment-1.json")
			nonces := filepath.Join(dir, "nonces-1.json")
			mustRunFrost(t, "commit", "--keys", keys, "--id", "1", "--output", commitment, "--nonces", nonces)
			wantCommitment, wantNonces := readFile(t, commitment), readFile(t, nonces)

			out, code := runFrost(t, "commit", "--keys", keys, "--id", "1",
				"--output", filepath.Join(dir, retryOutput), "--nonces", nonces)
			assertRefused(t, out, code)
			if !strings.Contains(out, "already exists") || !strings.Contains(out, "--nonces") {
				t.Errorf("the error does not explain the existing nonces file; output:\n%s", out)
			}
			if !bytes.Equal(readFile(t, commitment), wantCommitment) {
				t.Error("the retry changed the commitment file")
			}
			if !bytes.Equal(readFile(t, nonces), wantNonces) {
				t.Error("the retry changed the nonces file")
			}
		})
	}
}

func TestCommit_ConcurrentRunsShareNoNonces(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keys := generateKeys(t, dir, "2")
	nonces := filepath.Join(dir, "nonces-1.json")

	const runs = 4
	var codes [runs]int
	commitmentPath := func(i int) string { return filepath.Join(dir, fmt.Sprintf("commitment-%d.json", i)) }

	// The group returns once all its parallel runs have finished.
	t.Run("group", func(t *testing.T) {
		for i := range runs {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				_, codes[i] = runFrost(t, "commit", "--keys", keys, "--id", "1",
					"--output", commitmentPath(i), "--nonces", nonces)
			})
		}
	})

	succeeded := 0
	for i, code := range codes {
		if code == 0 {
			succeeded++
			readFile(t, commitmentPath(i))
		} else {
			assertNoFile(t, commitmentPath(i))
		}
	}
	if succeeded != 1 {
		t.Errorf("%d runs succeeded on one nonces path, want 1", succeeded)
	}
	if !json.Valid(readFile(t, nonces)) {
		t.Error("the nonces file is not valid JSON")
	}
}

func TestCommit_RefusesOneFileForBothOutputs(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for _, name := range []string{"same path", "symlink"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			nonces := filepath.Join(dir, "nonces-1.json")
			output := nonces
			if name == "symlink" {
				output = filepath.Join(dir, "commitment-1.json")
				if err := os.Symlink(nonces, output); err != nil {
					t.Skipf("creating a symlink: %v", err)
				}
			}

			out, code := runFrost(t, "commit", "--keys", keys, "--id", "1", "--output", output, "--nonces", nonces)
			assertRefused(t, out, code)
			assertNoFile(t, nonces)
		})
	}
}

func TestCommit_RefusesExistingNoncesFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keys := generateKeys(t, dir, "2")
	commitment := filepath.Join(dir, "commitment-1.json")
	nonces := filepath.Join(dir, "nonces-1.json")
	if err := os.WriteFile(nonces, []byte("old"), 0600); err != nil {
		t.Fatalf("writing the old nonces file: %v", err)
	}
	if err := os.Chmod(nonces, 0644); err != nil {
		t.Fatalf("changing the mode: %v", err)
	}

	out, code := runFrost(t, "commit", "--keys", keys, "--id", "1", "--output", commitment, "--nonces", nonces)
	assertRefused(t, out, code)
	assertNoFile(t, commitment)
	if got := string(readFile(t, nonces)); got != "old" {
		t.Error("nonces were written to a file with mode 0644")
	}
}

func TestCommit_RefusesDanglingNoncesSymlink(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for name, output := range map[string]string{
		"writable commitment path":   "commitment-1.json",
		"unwritable commitment path": filepath.Join("missing", "commitment-1.json"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			target := filepath.Join(dir, "target.json")
			nonces := filepath.Join(dir, "nonces-1.json")
			if err := os.Symlink(target, nonces); err != nil {
				t.Skipf("creating a symlink: %v", err)
			}

			commitment := filepath.Join(dir, output)
			out, code := runFrost(t, "commit", "--keys", keys, "--id", "1", "--output", commitment, "--nonces", nonces)
			assertRefused(t, out, code)
			assertNoFile(t, target)
			assertNoFile(t, commitment)
			if _, err := os.Lstat(nonces); err != nil {
				t.Errorf("the symlink was changed: %v", err)
			}
		})
	}
}
