package main

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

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

// frostCommand returns the command that runs args in a child process, for the tests that
// need its working directory or a time limit. The child is killed after 30 seconds.
func frostCommand(t *testing.T, args ...string) (cmd *exec.Cmd, timedOut func() bool) {
	t.Helper()

	encoded, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("encoding arguments: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("finding the test binary: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	cmd = exec.CommandContext(ctx, self, "-test.run=^TestRun_Version$")
	cmd.Env = append(os.Environ(), subprocessEnv+"=1", commandArgsEnv+"="+string(encoded))
	return cmd, func() bool { return errors.Is(ctx.Err(), context.DeadlineExceeded) }
}

// makePipe creates a named pipe in dir and returns its path.
func makePipe(t *testing.T, dir string) string {
	t.Helper()

	mkfifo, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("no mkfifo command")
	}
	path := filepath.Join(dir, "pipe")
	if out, err := exec.CommandContext(t.Context(), mkfifo, path).CombinedOutput(); err != nil {
		t.Skipf("creating a named pipe: %v (output: %s)", err, out)
	}
	return path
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
		"", ",", "1,,3", "1,2,", "1,x", "1,2x", "1,2,x", "1,1", "1,2,1", "0,1", "-1,2", "1,65536", "1,65538", "1,70000",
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

// assertRangeError checks the error for an id that is a number above 65535. A
// conversion that wraps would turn 65537 into participant 1.
func assertRangeError(t *testing.T, out, id string) {
	t.Helper()

	want := "identifier " + id + " is out of range (1-65535)"
	if slices.Contains([]string{"65536", "65537", "70000"}, id) && !strings.Contains(out, want) {
		t.Errorf("the error does not contain %q; output:\n%s", want, out)
	}
}

func TestParticipantID_RefusesOutOfRange(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for _, id := range []string{"", "0", "-1", "x", "65536", "65537", "70000", "99999999999999999999999"} {
		t.Run("commit "+id, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			commitment := filepath.Join(dir, "commitment.json")
			nonces := filepath.Join(dir, "nonces.json")
			out, code := runFrost(t, "commit", "--keys", keys, "--id", id, "--output", commitment, "--nonces", nonces)
			assertRefused(t, out, code)
			assertRangeError(t, out, id)
			assertNoFile(t, commitment)
			assertNoFile(t, nonces)
		})
		t.Run("sign-share "+id, func(t *testing.T) {
			t.Parallel()

			share := filepath.Join(t.TempDir(), "share.json")
			out, code := runFrost(t, "sign-share", "--keys", keys, "--id", id, "--message", "hello", "--output", share)
			assertRefused(t, out, code)
			assertRangeError(t, out, id)
			assertNoFile(t, share)
		})
	}
}

// assertDirNames checks that dir holds exactly the named entries, so that a leftover temporary file is noticed.
func assertDirNames(t *testing.T, dir string, want ...string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("listing the directory: %v", err)
	}
	got := make([]string, 0, len(entries))
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the directory holds %q, want %q", got, want)
	}
}

func writeFile(t *testing.T, path, data string, mode fs.FileMode) {
	t.Helper()

	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatalf("writing %s: %v", filepath.Base(path), err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("changing the mode of %s: %v", filepath.Base(path), err)
	}
}

func assertContent(t *testing.T, path, want string) {
	t.Helper()

	if got := string(readFile(t, path)); got != want {
		t.Errorf("%s holds %q, want %q", filepath.Base(path), got, want)
	}
}

func TestCommit_NoncesFailureLeavesNoFile(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	t.Run("create", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		out, code := runFrost(t, "commit", "--keys", keys, "--id", "1",
			"--output", filepath.Join(dir, "commitment-1.json"), "--nonces", filepath.Join(dir, "missing", "nonces-1.json"))
		assertRefused(t, out, code)
		assertDirNames(t, dir)
	})
	t.Run("write", func(t *testing.T) {
		t.Parallel()

		sh, err := exec.LookPath("sh")
		if err != nil || runtime.GOOS == "windows" {
			t.Skip("needs a shell with ulimit")
		}
		dir := t.TempDir()
		args, err := json.Marshal([]string{"commit", "--keys", keys, "--id", "1",
			"--output", filepath.Join(dir, "commitment-1.json"), "--nonces", filepath.Join(dir, "nonces-1.json")})
		if err != nil {
			t.Fatal(err)
		}

		// A file size limit of 0 lets the nonces file be created but not written.
		cmd := exec.CommandContext(t.Context(), sh, "-c", `ulimit -f 0 && exec "$0" "$@"`, os.Args[0], "-test.run=^TestRun_Version$")
		cmd.Env = append(os.Environ(), subprocessEnv+"=1", commandArgsEnv+"="+string(args))
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("a failed nonces write was not reported; output:\n%s", out)
		}
		assertRefused(t, string(out), cmd.ProcessState.ExitCode())
		assertRunAgainAdvice(t, string(out))
		assertDirNames(t, dir)
	})
}

// assertRunAgainAdvice checks that a failed run says what to do.
func assertRunAgainAdvice(t *testing.T, out string) {
	t.Helper()

	for _, want := range []string{"do not share", "run commit again"} {
		if !strings.Contains(out, want) {
			t.Errorf("the error does not contain %q; output:\n%s", want, out)
		}
	}
}

// assertMatchingFiles checks that the commitment belongs to the nonces.
func assertMatchingFiles(t *testing.T, noncesPath string, commitmentData []byte) {
	t.Helper()

	var nonces struct {
		Hiding  string `json:"hiding_nonce"`
		Binding string `json:"binding_nonce"`
	}
	var commitment struct {
		Hiding  string `json:"hiding_commitment"`
		Binding string `json:"binding_commitment"`
	}
	if err := errors.Join(json.Unmarshal(readFile(t, noncesPath), &nonces), json.Unmarshal(commitmentData, &commitment)); err != nil {
		t.Fatalf("parsing the files: %v", err)
	}
	grp := getCiphersuite("").Group()
	for nonce, want := range map[string]string{nonces.Hiding: commitment.Hiding, nonces.Binding: commitment.Binding} {
		raw, err := hex.DecodeString(nonce)
		if err != nil {
			t.Fatalf("decoding a nonce: %v", err)
		}
		scalar, err := grp.DeserializeScalar(raw)
		if err != nil {
			t.Fatalf("deserializing a nonce: %v", err)
		}
		if got := hex.EncodeToString(grp.ScalarBaseMult(scalar).Bytes()); got != want {
			t.Errorf("the nonces give commitment %s, the file has %s", got, want)
		}
	}
}

func TestCommit_CommitmentFailureRemovesNonces(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for name, output := range map[string]string{
		"create": filepath.Join("missing", "commitment-1.json"),
		"write":  "/dev/full",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			if filepath.IsAbs(output) {
				if _, err := os.Stat(output); err != nil {
					t.Skipf("no %s", output)
				}
			} else {
				output = filepath.Join(dir, output)
			}
			out, code := runFrost(t, "commit", "--keys", keys, "--id", "1",
				"--output", output, "--nonces", filepath.Join(dir, "nonces-1.json"))
			assertRefused(t, out, code)
			assertRunAgainAdvice(t, out)
			assertDirNames(t, dir)
		})
	}
}

// TestCommit_CommitmentFailureKeepsReplacedNonces stops the command while it writes the
// commitment to a full pipe, puts another file at the nonces path and lets the write fail.
func TestCommit_CommitmentFailureKeepsReplacedNonces(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for _, kind := range []string{"not replaced", "deleted", "moved"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			output := makePipe(t, dir)
			pipe, err := os.OpenFile(output, os.O_RDWR, 0)
			if err != nil {
				t.Skipf("opening both ends of the pipe: %v", err)
			}
			defer func() { _ = pipe.Close() }()
			if err := pipe.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Skipf("no deadline for a pipe: %v", err)
			}
			if _, err := pipe.Write(make([]byte, 4<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("filling the pipe: %v", err)
			}

			nonces, moved := filepath.Join(dir, "nonces-1.json"), filepath.Join(dir, "moved.json")
			var out bytes.Buffer
			cmd, timedOut := frostCommand(t, "commit", "--keys", keys, "--id", "1", "--output", output, "--nonces", nonces)
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			for data := []byte(nil); !json.Valid(data); data, _ = os.ReadFile(nonces) {
				if timedOut() {
					t.Fatal("the command did not write the nonces")
				}
				time.Sleep(5 * time.Millisecond)
			}

			left := []string{"pipe"}
			switch kind {
			case "deleted":
				err = os.Remove(nonces)
			case "moved":
				err = os.Rename(nonces, moved)
				left = append(left, "moved.json")
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind != "not replaced" {
				writeFile(t, nonces, "other", 0600)
				left = append(left, "nonces-1.json")
			}

			// Without a reader the write fails.
			if err := pipe.Close(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err == nil || timedOut() {
				t.Fatalf("the failed write was not reported (error: %v); output:\n%s", err, out.String())
			}
			assertRefused(t, out.String(), cmd.ProcessState.ExitCode())
			assertRunAgainAdvice(t, out.String())
			assertDirNames(t, dir, left...)
			if kind != "not replaced" {
				assertContent(t, nonces, "other")
				if !strings.Contains(out.String(), nonces) {
					t.Errorf("the error does not name the replaced file; output:\n%s", out.String())
				}
			}
			if kind == "moved" {
				assertContent(t, moved, "")
			}
		})
	}
}

// TestCommit_KeyFileErrorDoesNotWaitForPipe uses a pipe that nobody reads.
func TestCommit_KeyFileErrorDoesNotWaitForPipe(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keys := filepath.Join(t.TempDir(), "keys.json")
	writeFile(t, keys, "not JSON", 0600)

	cmd, timedOut := frostCommand(t, "commit", "--keys", keys, "--id", "1",
		"--output", makePipe(t, dir), "--nonces", filepath.Join(dir, "nonces-1.json"))
	out, _ := cmd.CombinedOutput()
	if timedOut() {
		t.Fatal("the command waited for a reader of the pipe")
	}
	assertRefused(t, string(out), cmd.ProcessState.ExitCode())
	if !strings.Contains(string(out), "parsing keys file") {
		t.Errorf("the error does not name the keys file; output:\n%s", out)
	}
	assertDirNames(t, dir, "pipe")
}

func TestCommit_WritesBothFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keys := generateKeys(t, t.TempDir(), "2")
	commitment := filepath.Join(dir, "commitment-1.json")
	nonces := filepath.Join(dir, "nonces-1.json")

	mustRunFrost(t, "commit", "--keys", keys, "--id", "1", "--output", commitment, "--nonces", nonces)
	assertMatchingFiles(t, nonces, readFile(t, commitment))
	assertDirNames(t, dir, "commitment-1.json", "nonces-1.json")
	for _, path := range []string{commitment, nonces} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Errorf("%s has mode %o, want 600", filepath.Base(path), info.Mode().Perm())
		}
	}
}

func TestCommit_WritesToPipe(t *testing.T) {
	t.Parallel()

	if _, err := os.Stat("/dev/stdout"); err != nil {
		t.Skip("no /dev/stdout")
	}
	dir := t.TempDir()
	keys := generateKeys(t, t.TempDir(), "2")
	nonces := filepath.Join(dir, "nonces-1.json")

	// The output of the child process is a pipe.
	out := mustRunFrost(t, "commit", "--keys", keys, "--id", "1", "--output", "/dev/stdout", "--nonces", nonces)
	start, end := strings.Index(out, "{"), strings.Index(out, "}")
	if start < 0 || end < start {
		t.Fatalf("the output has no commitment; output:\n%s", out)
	}
	assertMatchingFiles(t, nonces, []byte(out[start:end+1]))
	assertDirNames(t, dir, "nonces-1.json")
}

func TestCommit_ConcurrentRunsShareNoFile(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for _, shared := range []string{"nonces", "output"} {
		t.Run(shared, func(t *testing.T) {
			t.Parallel()

			const runs = 4
			var codes [runs]int
			dir := t.TempDir()
			path := func(flag string, i int) string {
				if flag == shared {
					return filepath.Join(dir, flag+".json")
				}
				return filepath.Join(dir, fmt.Sprintf("%s-%d.json", flag, i))
			}

			// The group returns once all its parallel runs have finished.
			t.Run("group", func(t *testing.T) {
				for i := range runs {
					t.Run(fmt.Sprint(i), func(t *testing.T) {
						t.Parallel()
						_, codes[i] = runFrost(t, "commit", "--keys", keys, "--id", "1",
							"--output", path("output", i), "--nonces", path("nonces", i))
					})
				}
			})

			succeeded := 0
			for i, code := range codes {
				if code == 0 {
					succeeded++
					assertMatchingFiles(t, path("nonces", i), readFile(t, path("output", i)))
				} else if shared == "nonces" {
					assertNoFile(t, path("output", i))
				} else {
					assertNoFile(t, path("nonces", i))
				}
			}
			if succeeded != 1 {
				t.Errorf("%d runs succeeded with one %s path, want 1", succeeded, shared)
			}
		})
	}
}

func TestCommit_RefusesOneFileForBothOutputs(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for _, name := range []string{"same path", "same file", "relative path", "symlinked directory", "symlink"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			nonces := filepath.Join(dir, "nonces-1.json")
			output, want := nonces, "the same file"
			var left []string
			switch name {
			case "same file":
				output = dir + "/./nonces-1.json"
			case "relative path":
				output = "nonces-1.json"
			case "symlinked directory":
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(dir, link); err != nil {
					t.Skipf("creating a symlink: %v", err)
				}
				output = filepath.Join(link, "nonces-1.json")
			case "symlink":
				output, want = filepath.Join(dir, "commitment-1.json"), "already exists"
				left = []string{"commitment-1.json"}
				if err := os.Symlink(nonces, output); err != nil {
					t.Skipf("creating a symlink: %v", err)
				}
			}

			cmd, _ := frostCommand(t, "commit", "--keys", keys, "--id", "1", "--output", output, "--nonces", nonces)
			cmd.Dir = dir
			out, _ := cmd.CombinedOutput()
			assertRefused(t, string(out), cmd.ProcessState.ExitCode())
			if !strings.Contains(string(out), want) {
				t.Errorf("the error does not contain %q; output:\n%s", want, out)
			}
			assertDirNames(t, dir, left...)
		})
	}
}

// TestCommit_RefusesExistingPath puts something at one of the two paths and
// checks that it is left as it was and that the other file is not created.
func TestCommit_RefusesExistingPath(t *testing.T) {
	t.Parallel()

	keys := generateKeys(t, t.TempDir(), "2")

	for _, flag := range []string{"--output", "--nonces"} {
		for _, kind := range []string{"file", "read-only file", "symlink", "dangling symlink"} {
			t.Run(flag+" "+kind, func(t *testing.T) {
				t.Parallel()

				dir := t.TempDir()
				existing := filepath.Join(dir, "existing.json")
				target := filepath.Join(dir, "target.json")
				left := []string{"existing.json"}
				switch kind {
				case "file":
					writeFile(t, existing, "old", 0644)
				case "read-only file":
					writeFile(t, existing, "old", 0400)
				case "symlink":
					writeFile(t, target, "old", 0600)
					left = append(left, "target.json")
				}
				if strings.Contains(kind, "symlink") {
					if err := os.Symlink(target, existing); err != nil {
						t.Skipf("creating a symlink: %v", err)
					}
				}

				paths := map[string]string{"--output": filepath.Join(dir, "o.json"), "--nonces": filepath.Join(dir, "n.json")}
				paths[flag] = existing
				out, code := runFrost(t, "commit", "--keys", keys, "--id", "1",
					"--output", paths["--output"], "--nonces", paths["--nonces"])
				assertRefused(t, out, code)
				if !strings.Contains(out, "already exists") || !strings.Contains(out, flag) {
					t.Errorf("the error does not explain the existing file; output:\n%s", out)
				}
				if kind != "dangling symlink" {
					assertContent(t, existing, "old")
				}
				assertDirNames(t, dir, left...)
			})
		}
	}
}

// TestWriteCommitFiles_KeepsCommitmentCreatedMeanwhile covers a commitment that
// appears after the check of --output.
func TestWriteCommitFiles_KeepsCommitmentCreatedMeanwhile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	nonces, commitment := filepath.Join(dir, "nonces-1.json"), filepath.Join(dir, "commitment-1.json")
	writeFile(t, commitment, "old", 0600)

	err := writeCommitFiles(nonces, commitment, []byte("nonces"), []byte("new"))
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("error = %v, want one that says that the file already exists", err)
	}
	assertContent(t, commitment, "old")
	assertDirNames(t, dir, "commitment-1.json")
}
