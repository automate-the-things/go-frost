//go:build integration

package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/group/ristretto255"
	"github.com/jeremyhahn/go-frost/pkg/frost/service"
)

// waitTimeout bounds each wait for an event of a test. It is well below the timeout of the coordinator's client.
const waitTimeout = 5 * time.Second

// waitFor reports whether ch is closed within waitTimeout.
func waitFor(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	case <-time.After(waitTimeout):
		return false
	}
}

// callTimeout bounds a call that a defect can block. It is longer than the default limit of a node's shutdown, whose own
// error is then reported, and a third of the timeout of the coordinator's client.
const callTimeout = 2 * waitTimeout

// bounded returns the error of call, or another error if call does not return within callTimeout.
func bounded(name string, call func() error) error {
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(callTimeout):
		return fmt.Errorf("%s did not return within %v", name, callTimeout)
	}
}

// cluster is a signing group with its running nodes.
type cluster struct {
	suite          ciphersuite.Ciphersuite
	minSigners     uint32
	groupPublicKey []byte
	nodes          []*Node
}

// startCluster generates keys for participants 1 to maxSigners and starts the nodes of the participants in running,
// or of all participants if running is empty. The nodes are stopped when the test ends.
func startCluster(t *testing.T, minSigners, maxSigners uint32, running ...frost.Identifier) *cluster {
	t.Helper()
	suite := ristretto255_sha512.New()

	participantIDs := make([]frost.Identifier, maxSigners)
	for i := range participantIDs {
		participantIDs[i] = frost.Identifier(i + 1)
	}
	config := frost.Configuration{
		MinSigners: minSigners,
		MaxSigners: maxSigners,
		Group:      suite.Group(),
	}
	keyPackages, groupPubKey, err := service.NewFrostService(suite).GenerateKeys(config, participantIDs)
	if err != nil {
		t.Fatalf("GenerateKeys failed: %v", err)
	}

	if len(running) == 0 {
		running = participantIDs
	}
	c := &cluster{suite: suite, minSigners: minSigners, groupPublicKey: groupPubKey.Bytes()}
	addr := ownLoopback(t)
	for _, id := range running {
		node := NewNode(id, addr, suite, keyPackages[id-1])
		startNode(t, node)
		c.nodes = append(c.nodes, node)
	}
	return c
}

// startNode starts a node and stops it when the test ends.
func startNode(t *testing.T, node *Node) {
	t.Helper()
	if err := bounded("Start", node.Start); err != nil {
		t.Fatalf("Failed to start node: %v", err)
	}
	t.Cleanup(func() {
		if err := bounded("Stop", node.Stop); err != nil {
			t.Errorf("Failed to stop node: %v", err)
		}
	})
}

// handle makes a node that has not started answer requests for path with handler.
func handle(node *Node, path string, handler http.HandlerFunc) {
	mux := http.NewServeMux()
	mux.Handle("/", node.server.Handler)
	mux.HandleFunc(path, handler)
	node.server.Handler = mux
}

// ownLoopback returns an address with port 0 on a loopback IP that belongs to this process, so that no concurrent test
// run takes over the port of a node that has stopped. Where only 127.0.0.1 can be bound, it returns that one.
func ownLoopback(t *testing.T) string {
	t.Helper()
	pid := os.Getpid()
	addr := fmt.Sprintf("127.%d.%d.%d:0", 1+pid>>16&0x7f, pid>>8&0xff, pid&0xff)
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", addr)
	if err != nil {
		return "127.0.0.1:0"
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("release loopback address: %v", err)
	}
	return addr
}

// requireStopped fails the test unless the serving goroutine of a node has ended, its listener is closed and its address
// refuses connections. On 127.0.0.1 another process can take over the released port, so the address is not dialed there.
func requireStopped(t *testing.T, node *Node) {
	t.Helper()
	select {
	case <-node.served:
	default:
		t.Error("The serving goroutine still runs")
	}
	if ln, ok := node.listener.(*net.TCPListener); !ok || !errors.Is(ln.SetDeadline(time.Time{}), net.ErrClosed) {
		t.Error("The listener is still open")
	}
	if !strings.HasPrefix(node.Addr(), "127.0.0.1:") {
		ctx, cancel := context.WithTimeout(t.Context(), waitTimeout)
		defer cancel()
		if err := node.checkHealth(ctx); !isConnRefused(err) {
			t.Errorf("Expected a refused connection, got: %v", err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

// requireAnswers fails the test unless a node answers its health check.
func requireAnswers(t *testing.T, node *Node) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), waitTimeout)
	defer cancel()
	if err := node.checkHealth(ctx); err != nil {
		t.Fatalf("The node does not answer: %v", err)
	}
}

// startAndStop calls Start, Stop and Addr of a node concurrently and returns the errors of Start and Stop.
// Stop is called once ready is closed, or at once if ready is nil.
func startAndStop(t *testing.T, node *Node, ready <-chan struct{}) (startErr, stopErr error) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Go(func() { startErr = node.Start() })
	wg.Go(func() { node.Addr() })
	wg.Go(func() {
		if ready != nil && !waitFor(ready) {
			stopErr = errors.New("the node did not become ready for Stop")
			return
		}
		stopErr = node.Stop()
	})
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	if !waitFor(done) {
		t.Fatalf("Start and Stop did not both return within %v", waitTimeout)
	}
	return startErr, stopErr
}

// coordinator returns a coordinator that knows the nodes at addrs. Its idle connections are closed when the test
// ends. Cleanups run last in, first out, so this happens before the nodes stop and wait for their connections.
func (c *cluster) coordinator(t *testing.T, addrs map[frost.Identifier]string) *NetworkCoordinator {
	t.Helper()
	nc := NewNetworkCoordinator(c.suite, addrs, c.groupPublicKey, c.minSigners)
	t.Cleanup(nc.client.CloseIdleConnections)
	return nc
}

// transportOf returns the HTTP transport of a coordinator.
func transportOf(t *testing.T, nc *NetworkCoordinator) *http.Transport {
	t.Helper()
	transport, ok := nc.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Expected the coordinator to have an HTTP transport, got: %T", nc.client.Transport)
	}
	return transport
}

// addrsOf maps each node to the address it actually bound. Nodes are created
// with port 0, so the real port is only known after Start returns.
func addrsOf(nodes ...*Node) map[frost.Identifier]string {
	addrs := make(map[frost.Identifier]string, len(nodes))
	for _, n := range nodes {
		addrs[n.id] = n.Addr()
	}
	return addrs
}

// listen returns a listener on a free loopback port. Nothing accepts its connections.
func listen(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on a free port: %v", err)
	}
	return ln
}

// refuseDial makes the transport of a coordinator refuse connections to addr, with the error of a refused connection of
// the platform. Connections to other addresses are real.
func refuseDial(t *testing.T, nc *NetworkCoordinator, addr string) {
	t.Helper()
	refused := syscall.ECONNREFUSED
	if runtime.GOOS == "windows" {
		refused = syscall.Errno(10061) // WSAECONNREFUSED: syscall.ECONNREFUSED has another value there
	}
	var dialer net.Dialer
	transportOf(t, nc).DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
		if target == addr {
			return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", refused)}
		}
		return dialer.DialContext(ctx, network, target)
	}
}

// stalledAddr returns a loopback address that takes connections and never answers.
func stalledAddr(t *testing.T) string {
	t.Helper()
	ln := listen(t)
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Errorf("close stalled listener: %v", err)
		}
	})
	return ln.Addr().String()
}

// requireVerifies fails the test unless the verifier node accepts the signature.
func requireVerifies(t *testing.T, nc *NetworkCoordinator, verifier frost.Identifier, message []byte, signature frost.Signature) {
	t.Helper()
	valid, err := nc.VerifySignature(verifier, message, signature)
	if err != nil {
		t.Fatalf("Verification request failed: %v", err)
	}
	if !valid {
		t.Fatal("Signature verification failed")
	}
}

// sign calls Sign of a coordinator, bounded by callTimeout.
func sign(nc *NetworkCoordinator, participants []frost.Identifier, message []byte) (frost.Signature, error) {
	var signature frost.Signature
	err := bounded("Sign", func() (err error) {
		signature, err = nc.Sign(participants, message)
		return err
	})
	if err != nil {
		return frost.Signature{}, err
	}
	return signature, nil
}

// signAndVerify signs with the given participants and has the verifier node check the signature.
func signAndVerify(
	t *testing.T,
	nc *NetworkCoordinator,
	participants []frost.Identifier,
	verifier frost.Identifier,
	message []byte,
) frost.Signature {
	t.Helper()
	signature, err := sign(nc, participants, message)
	if err != nil {
		t.Fatalf("Distributed signing failed: %v", err)
	}
	if signature.R == nil || signature.Z == nil {
		t.Fatal("Signature has nil components")
	}
	requireVerifies(t, nc, verifier, message, signature)
	return signature
}

// TestDistributedSigning2of3 tests a 2-of-3 threshold signature over the network.
func TestDistributedSigning2of3(t *testing.T) {
	c := startCluster(t, 2, 3)
	coordinator := c.coordinator(t, addrsOf(c.nodes...))

	message := []byte("Distributed FROST signature test")
	signature := signAndVerify(t, coordinator, []frost.Identifier{1, 2}, 3, message)

	// Verify with wrong message should fail
	valid, err := coordinator.VerifySignature(3, []byte("Wrong message"), signature)
	if err != nil {
		t.Fatalf("Verification request failed: %v", err)
	}
	if valid {
		t.Error("Signature should not verify with wrong message")
	}
}

// TestDistributedSigning3of5 tests a 3-of-5 threshold signature over the network.
func TestDistributedSigning3of5(t *testing.T) {
	c := startCluster(t, 3, 5)
	coordinator := c.coordinator(t, addrsOf(c.nodes...))
	signAndVerify(t, coordinator, []frost.Identifier{1, 2, 3}, 4, []byte("3-of-5 distributed signature"))
}

// TestMultipleDistributedSessions tests multiple concurrent signing sessions.
func TestMultipleDistributedSessions(t *testing.T) {
	c := startCluster(t, 2, 3)
	coordinator := c.coordinator(t, addrsOf(c.nodes...))

	const concurrency = 5
	messages := make([][]byte, concurrency)
	for i := range messages {
		messages[i] = []byte(fmt.Sprintf("Concurrent message %d", i))
	}

	signatures := make([]frost.Signature, concurrency)
	var wg sync.WaitGroup
	for i, message := range messages {
		wg.Go(func() {
			sig, err := sign(coordinator, []frost.Identifier{1, 2}, message)
			if err != nil {
				t.Errorf("concurrent signing %d failed: %v", i, err)
				return
			}
			signatures[i] = sig

			// Verify immediately
			valid, err := coordinator.VerifySignature(3, message, sig)
			if err != nil {
				t.Errorf("concurrent verification %d failed: %v", i, err)
			} else if !valid {
				t.Errorf("concurrent signature %d verification failed", i)
			}
		})
	}
	wg.Wait()

	// A failed session has no signature to compare
	if t.Failed() {
		return
	}

	// Verify all signatures are different
	for i := range signatures {
		for j := i + 1; j < concurrency; j++ {
			if signatures[i].R.Equal(signatures[j].R) {
				t.Errorf("Signatures %d and %d have the same R value", i, j)
			}
		}
	}
}

// TestDifferentParticipantCombinations tests different participant combinations
// in a distributed environment.
func TestDifferentParticipantCombinations(t *testing.T) {
	c := startCluster(t, 2, 4)
	message := []byte("Test different combinations")

	// Test all possible 2-of-4 combinations
	combinations := []struct {
		name         string
		participants []frost.Identifier
		verifier     frost.Identifier
	}{
		{"Participants 1,2 verified by 3", []frost.Identifier{1, 2}, 3},
		{"Participants 1,3 verified by 4", []frost.Identifier{1, 3}, 4},
		{"Participants 1,4 verified by 2", []frost.Identifier{1, 4}, 2},
		{"Participants 2,3 verified by 1", []frost.Identifier{2, 3}, 1},
		{"Participants 2,4 verified by 3", []frost.Identifier{2, 4}, 3},
		{"Participants 3,4 verified by 1", []frost.Identifier{3, 4}, 1},
	}

	for _, combo := range combinations {
		t.Run(combo.name, func(t *testing.T) {
			coordinator := c.coordinator(t, addrsOf(c.nodes...))
			signAndVerify(t, coordinator, combo.participants, combo.verifier, message)
		})
	}
}

// TestNodeFailureHandling tests behavior when a node is unavailable.
func TestNodeFailureHandling(t *testing.T) {
	c := startCluster(t, 2, 3, 1, 3) // node 2 is "offline"
	message := []byte("Test with failed node")

	// Try to sign with node 1 and unavailable node 2
	addrs := addrsOf(c.nodes...)
	addrs[2] = "127.0.0.1:1" // never dialed
	coordinator := c.coordinator(t, addrs)
	refuseDial(t, coordinator, addrs[2])
	_, err := sign(coordinator, []frost.Identifier{1, 2}, message)
	if err == nil {
		t.Fatal("Expected signing to fail with unavailable node")
	}
	if !isConnRefused(err) || !strings.Contains(err.Error(), "participant 2 ") {
		t.Errorf("Expected a refused connection to participant 2, got: %v", err)
	}

	// Now sign with available nodes 1 and 3
	signAndVerify(t, c.coordinator(t, addrsOf(c.nodes...)), []frost.Identifier{1, 3}, 3, message)
}

// TestNetworkTimeout tests that the client's timeout ends the signing with a node that never answers, long before the
// default timeout, and that signing works afterwards when every node answers.
func TestNetworkTimeout(t *testing.T) {
	c := startCluster(t, 2, 3, 1, 2)
	message := []byte("Timeout test")
	signingParticipants := []frost.Identifier{1, 2}

	addrs := addrsOf(c.nodes...)
	addrs[2] = stalledAddr(t)
	shortTimeoutCoordinator := c.coordinator(t, addrs)
	shortTimeoutCoordinator.client.Timeout = 100 * time.Millisecond

	// Only the node that never answers, because on a slow machine a request to node 1 can exceed the short timeout too.
	_, err := sign(shortTimeoutCoordinator, []frost.Identifier{2}, message)
	if err == nil {
		t.Fatal("Expected signing to fail with a node that never answers")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() || !strings.Contains(err.Error(), "participant 2 /round1: ") {
		t.Errorf("Expected a timeout of participant 2 in round 1, got: %v", err)
	}

	// A coordinator with the normal timeout and the real address of node 2 works
	signAndVerify(t, c.coordinator(t, addrsOf(c.nodes...)), signingParticipants, 1, message)
}

// TestSessionIsolation verifies that different sessions don't interfere.
func TestSessionIsolation(t *testing.T) {
	c := startCluster(t, 2, 3)
	coordinator1 := c.coordinator(t, addrsOf(c.nodes...))
	coordinator2 := c.coordinator(t, addrsOf(c.nodes...))

	// Sign two different messages in parallel
	message1 := []byte("Session 1 message")
	message2 := []byte("Session 2 message")
	signingParticipants := []frost.Identifier{1, 2}

	var sig1, sig2 frost.Signature
	var err1, err2 error
	var wg sync.WaitGroup
	wg.Go(func() { sig1, err1 = sign(coordinator1, signingParticipants, message1) })
	wg.Go(func() { sig2, err2 = sign(coordinator2, signingParticipants, message2) })
	wg.Wait()

	if err := errors.Join(err1, err2); err != nil {
		t.Fatalf("Parallel signing failed: %v", err)
	}

	requireVerifies(t, coordinator1, 3, message1, sig1)
	requireVerifies(t, coordinator2, 3, message2, sig2)

	// Verify signatures are different
	if sig1.R.Equal(sig2.R) {
		t.Error("Parallel session signatures should have different R values")
	}
}

// TestRoundTwoTakesSessionOnce tests that a node answers only one round 2 request of a session.
func TestRoundTwoTakesSessionOnce(t *testing.T) {
	c := startCluster(t, 2, 3, 1, 2)
	coordinator := c.coordinator(t, addrsOf(c.nodes...))
	participants := []frost.Identifier{1, 2}
	commitments, err := coordinator.collectCommitments("session", participants)
	if err != nil {
		t.Fatalf("Round 1 failed: %v", err)
	}
	if _, err := coordinator.collectSignatureShares("session", participants, []byte("first"), commitments); err != nil {
		t.Fatalf("Round 2 failed: %v", err)
	}
	_, err = coordinator.collectSignatureShares("session", participants, []byte("second"), commitments)
	if err == nil || !strings.Contains(err.Error(), "/round2: status 404: Session not found") {
		t.Errorf("Expected an unknown session, got: %v", err)
	}
}

// TestLargeScaleDistributed tests a larger distributed deployment.
func TestLargeScaleDistributed(t *testing.T) {
	c := startCluster(t, 5, 7)
	coordinator := c.coordinator(t, addrsOf(c.nodes...))

	// Sign with exactly the threshold (5 participants)
	signAndVerify(t, coordinator, []frost.Identifier{1, 2, 3, 4, 5}, 6, []byte("Large scale distributed test"))
}

// TestVerifyUndecodableSignature tests that a signature or a group public key that cannot be decoded is an error,
// not an invalid signature.
func TestVerifyUndecodableSignature(t *testing.T) {
	c := startCluster(t, 2, 3)
	coordinator := c.coordinator(t, addrsOf(c.nodes...))
	message := []byte("message")
	signature := signAndVerify(t, coordinator, []frost.Identifier{1, 2}, 1, message)
	validR, validZ := signature.R.Bytes(), signature.Z.Bytes()
	undecodable := []byte{1}

	for _, tc := range []struct {
		name                 string
		r, z, groupPublicKey []byte
		want                 string
	}{
		{"R", undecodable, undecodable, c.groupPublicKey, "status 400: Invalid signature R"},
		{"Z", validR, undecodable, c.groupPublicKey, "status 400: Invalid signature Z"},
		{"group public key", validR, validZ, undecodable, "status 400: Invalid group public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := post[VerifyResponse](t.Context(), coordinator, 1, "verify", VerifyRequest{
				Message:        message,
				SignatureR:     tc.r,
				SignatureZ:     tc.z,
				GroupPublicKey: tc.groupPublicKey,
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Expected %q, got: %v", tc.want, err)
			}
		})
	}
}

// TestNodeStartAddressInUse tests that a node reports a port that is already taken, and that it can be started after
// that failure.
func TestNodeStartAddressInUse(t *testing.T) {
	c := startCluster(t, 2, 3, 1)
	taken := c.nodes[0]

	node := NewNode(2, taken.Addr(), c.suite, taken.keyPackage)
	if err := bounded("Start", node.Start); !isAddrInUse(err) {
		t.Fatalf("Expected an address in use, got: %v", err)
	}

	// Another address, because the test cannot rely on a port that it has released.
	node.server.Addr = ownLoopback(t)
	startNode(t, node)
	requireAnswers(t, node)
}

// TestNodeStartTwice tests that a second Start is rejected and leaves the running node as it is, so that Stop still
// ends it, and that a stopped node does not start again.
func TestNodeStartTwice(t *testing.T) {
	c := startCluster(t, 2, 3, 1)
	node := c.nodes[0]
	addr := node.Addr()
	requireRejected := func() {
		t.Helper()
		if err := bounded("Start", node.Start); err == nil || err.Error() != "node 1: already started" {
			t.Errorf("Expected a rejected Start, got: %v", err)
		}
		if got := node.Addr(); got != addr {
			t.Errorf("Expected the address to stay %s, got: %s", addr, got)
		}
	}

	requireRejected()
	requireAnswers(t, node)
	if err := bounded("Stop", node.Stop); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	requireStopped(t, node)
	requireRejected()
}

// TestNodeStartConcurrently tests that exactly one of several concurrent calls of Start succeeds, and that Stop then
// ends the node.
func TestNodeStartConcurrently(t *testing.T) {
	c := startCluster(t, 2, 3, 1)
	addr := ownLoopback(t)
	for range 50 {
		node := NewNode(2, addr, c.suite, c.nodes[0].keyPackage)
		errs := make([]error, 8)
		begin := make(chan struct{})
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() {
				<-begin
				errs[i] = bounded("Start", node.Start)
			})
		}
		close(begin)
		wg.Wait()

		succeeded := 0
		for _, err := range errs {
			if err == nil {
				succeeded++
			} else if err.Error() != "node 2: already started" {
				t.Errorf("Expected a rejected Start, got: %v", err)
			}
		}
		if succeeded != 1 {
			t.Errorf("Expected one successful Start, got: %d", succeeded)
		}
		requireAnswers(t, node)
		if err := bounded("Stop", node.Stop); err != nil {
			t.Errorf("Stop failed: %v", err)
		}
		requireStopped(t, node)
	}
}

// TestNodeStop tests that a stopped node has ended its serving goroutine and refuses connections.
func TestNodeStop(t *testing.T) {
	c := startCluster(t, 2, 3, 1)
	node := c.nodes[0]
	if err := bounded("Stop", node.Stop); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	requireStopped(t, node)
}

// TestNodeStopDuringStart tests that a node is stopped once concurrent calls of Start and Stop have both returned.
// Stop runs in turn at once, which is mostly before the server serves, and when the server handles the health check.
// That request is then still answered, so Start succeeds.
func TestNodeStopDuringStart(t *testing.T) {
	c := startCluster(t, 2, 3, 1)
	addr := ownLoopback(t)
	for i := range 400 {
		node := NewNode(2, addr, c.suite, c.nodes[0].keyPackage)
		var serving chan struct{}
		if i%2 == 1 {
			serving = make(chan struct{})
			handle(node, "/health", func(w http.ResponseWriter, r *http.Request) {
				close(serving)
				node.handleHealth(w, r)
			})
		}
		startErr, stopErr := startAndStop(t, node, serving)
		if stopErr != nil {
			t.Fatalf("Stop failed: %v", stopErr)
		}
		if serving != nil && startErr != nil {
			t.Fatalf("Start failed although its health check was being answered: %v", startErr)
		}
		if startErr != nil && !strings.Contains(startErr.Error(), "node 2: health check on ") {
			t.Fatalf("Expected no error or a failed health check, got: %v", startErr)
		}
		requireStopped(t, node)
	}
}

// TestNodeStopDuringHealthCheck tests that Stop ends a node whose health check is still running, without waiting for
// the startup limit.
func TestNodeStopDuringHealthCheck(t *testing.T) {
	c := startCluster(t, 2, 3, 1)
	addr := ownLoopback(t)
	node := NewNode(2, addr, c.suite, c.nodes[0].keyPackage)
	node.startupTimeout = 4 * waitTimeout
	node.shutdownTimeout = 50 * time.Millisecond
	checking := make(chan struct{})
	handle(node, "/health", func(_ http.ResponseWriter, r *http.Request) {
		close(checking)
		<-r.Context().Done()
	})

	startErr, stopErr := startAndStop(t, node, checking)
	if !errors.Is(stopErr, context.DeadlineExceeded) {
		t.Errorf("Expected an exceeded shutdown deadline from Stop, got: %v", stopErr)
	}
	if startErr == nil || !strings.Contains(startErr.Error(), "node 2: health check on ") {
		t.Errorf("Expected a failed health check from Start, got: %v", startErr)
	}
	requireStopped(t, node)
}

// TestNodeStartHealthCheckFails tests that Start reports a failed health check and leaves nothing running.
func TestNodeStartHealthCheckFails(t *testing.T) {
	c := startCluster(t, 2, 3, 1)
	addr := ownLoopback(t)
	ready := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})) // answers 200
	t.Cleanup(ready.Close)
	for _, tc := range []struct {
		name           string
		startupTimeout time.Duration
		health         http.HandlerFunc
		want           func(error) bool
	}{
		{
			"status 503", lifecycleTimeout,
			func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
			func(err error) bool { return strings.HasSuffix(err.Error(), ": status 503") },
		},
		{
			"redirect to an endpoint that answers 200", lifecycleTimeout,
			func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, ready.URL, http.StatusFound) },
			func(err error) bool { return strings.HasSuffix(err.Error(), ": status 302") },
		},
		{
			"stalled", 100 * time.Millisecond,
			func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
			func(err error) bool { return errors.Is(err, context.DeadlineExceeded) },
		},
		{
			"truncated body", lifecycleTimeout,
			func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Content-Length", "1") },
			func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := NewNode(2, addr, c.suite, c.nodes[0].keyPackage)
			node.startupTimeout = tc.startupTimeout
			handle(node, "/health", tc.health)

			err := bounded("Start", node.Start)
			if err == nil {
				t.Cleanup(func() {
					if err := bounded("Stop", node.Stop); err != nil {
						t.Errorf("Failed to stop node: %v", err)
					}
				})
				t.Fatal("Expected Start to fail")
			}
			// An exceeded deadline of the shutdown must not pass for one of the health check.
			if !tc.want(err) || !strings.HasPrefix(err.Error(), "node 2: health check on ") ||
				strings.Contains(err.Error(), "shutdown") {
				t.Errorf("Unexpected error: %v", err)
			}
			requireStopped(t, node)
		})
	}
}

// TestNodeStopReturnsServeError tests that Stop returns the error that ended the serving goroutine.
func TestNodeStopReturnsServeError(t *testing.T) {
	c := startCluster(t, 2, 3, 1)
	node := NewNode(2, "127.0.0.1:0", c.suite, c.nodes[0].keyPackage)
	if err := bounded("Start", node.Start); err != nil {
		t.Fatalf("Failed to start node: %v", err)
	}
	if err := node.listener.Close(); err != nil {
		t.Errorf("close the listener of the node: %v", err)
	}
	// Stop must find a server that has failed: a shutdown that comes first ends it without an error.
	if !waitFor(node.served) {
		t.Fatalf("The serving goroutine did not end within %v after its listener was closed", waitTimeout)
	}

	err := bounded("Stop", node.Stop)
	if !errors.Is(err, net.ErrClosed) || !strings.Contains(err.Error(), "node 2: serve: ") {
		t.Errorf("Expected the serve error of the closed listener, got: %v", err)
	}
}

// TestNodeStopClosesOpenConnections tests that Stop reports an exceeded shutdown deadline and closes the connection
// of a request that is still being handled.
func TestNodeStopClosesOpenConnections(t *testing.T) {
	c := startCluster(t, 2, 3, 1)
	node := NewNode(2, "127.0.0.1:0", c.suite, c.nodes[0].keyPackage)
	node.shutdownTimeout = 50 * time.Millisecond

	handling := make(chan struct{})
	release := make(chan struct{})
	handle(node, "/hold", func(http.ResponseWriter, *http.Request) {
		close(handling)
		<-release
	})
	startNode(t, node)
	defer close(release)

	dialer := net.Dialer{Timeout: waitTimeout}
	conn, err := dialer.DialContext(t.Context(), "tcp", node.Addr())
	if err != nil {
		t.Fatalf("connect to the node: %v", err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close the connection: %v", err)
		}
	}()
	if _, err := fmt.Fprintf(conn, "GET /hold HTTP/1.1\r\nHost: %s\r\n\r\n", node.Addr()); err != nil {
		t.Fatalf("send request: %v", err)
	}
	if !waitFor(handling) {
		t.Fatal("The request did not reach the handler")
	}

	err = bounded("Stop", node.Stop)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "node 2: shutdown: ") {
		t.Errorf("Expected an exceeded shutdown deadline, got: %v", err)
	}

	// The handler still runs and has written nothing, so only a closed connection ends this read early.
	if err := conn.SetReadDeadline(time.Now().Add(waitTimeout)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	n, err := conn.Read(make([]byte, 1))
	if n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Expected a closed connection, got: %d bytes, error %v", n, err)
	}
}

// wrappedTransport is a default transport of another type than *http.Transport.
type wrappedTransport struct{ http.RoundTripper }

// TestCoordinatorTransport tests that a coordinator closes idle connections after a time, limits its requests and does
// not share the default transport, also if the process has replaced that one by another type.
// It changes http.DefaultTransport, so no test of this package may run in parallel with it.
func TestCoordinatorTransport(t *testing.T) {
	original := http.DefaultTransport
	for _, tc := range []struct {
		name             string
		defaultTransport http.RoundTripper
	}{
		{"original default transport", original},
		{"wrapped default transport", wrappedTransport{original}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() { http.DefaultTransport = original })
			http.DefaultTransport = tc.defaultTransport

			c := &cluster{suite: ristretto255_sha512.New(), minSigners: 2}
			coordinator := c.coordinator(t, nil)
			transport := transportOf(t, coordinator)
			if transport == original {
				t.Error("The coordinator uses the shared default transport")
			}
			if transport.IdleConnTimeout <= 0 {
				t.Errorf("Expected a finite idle timeout, got: %v", transport.IdleConnTimeout)
			}
			if timeout := coordinator.client.Timeout; timeout <= callTimeout {
				t.Errorf("Expected a finite request timeout above %v, got: %v", callTimeout, timeout)
			}
		})
	}
}

// TestPostRedirect tests that a redirect is an error, and that no request is sent to its target.
func TestPostRedirect(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			mux := http.NewServeMux()
			mux.Handle("/verify", http.RedirectHandler("/target", status))
			mux.HandleFunc("/target", func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("The redirect was followed with %s", r.Method)
				if _, err := io.WriteString(w, `{"valid":true}`); err != nil {
					t.Errorf("write answer: %v", err)
				}
			})
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)

			c := &cluster{suite: ristretto255_sha512.New(), minSigners: 2}
			coordinator := c.coordinator(t, map[frost.Identifier]string{1: server.Listener.Addr().String()})
			resp, err := post[VerifyResponse](t.Context(), coordinator, 1, "verify", VerifyRequest{})
			want := fmt.Sprintf("participant 1 /verify: status %d", status)
			if resp.Valid || err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("Expected %q, got: %+v, error %v", want, resp, err)
			}
		})
	}
}

// TestResponseSizeLimit tests that a response of the maximum size is read, and that a longer one is an error even
// if the part within the limit can be decoded.
func TestResponseSizeLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		want error
	}{
		{"exactly the limit", maxResponseSize, nil},
		{"one byte more", maxResponseSize + 1, errResponseTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer := []byte(`{"valid":true}`)
			answer = append(answer, bytes.Repeat([]byte(" "), tc.size-len(answer))...)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if _, err := w.Write(answer); err != nil {
					t.Errorf("write answer: %v", err)
				}
			}))
			t.Cleanup(server.Close)

			c := &cluster{suite: ristretto255_sha512.New(), minSigners: 2}
			coordinator := c.coordinator(t, map[frost.Identifier]string{1: server.Listener.Addr().String()})
			resp, err := post[VerifyResponse](t.Context(), coordinator, 1, "verify", VerifyRequest{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Expected error %v, got: %v", tc.want, err)
			}
			if resp.Valid != (tc.want == nil) {
				t.Errorf("Unexpected decoded response: %+v", resp)
			}
		})
	}
}

// TestPostBadResponse tests that an incomplete response and one that is not JSON are errors, although the status is 200.
func TestPostBadResponse(t *testing.T) {
	for _, tc := range []struct {
		name, contentLength, answer, want string
	}{
		{"truncated", "100", `{"valid":true}`, "read response with status 200: unexpected EOF"},
		{"not JSON", "2", "OK", "decode response: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", tc.contentLength)
				if _, err := io.WriteString(w, tc.answer); err != nil {
					t.Errorf("write answer: %v", err)
				}
			}))
			t.Cleanup(server.Close)

			c := &cluster{suite: ristretto255_sha512.New(), minSigners: 2}
			coordinator := c.coordinator(t, map[frost.Identifier]string{1: server.Listener.Addr().String()})
			resp, err := post[VerifyResponse](t.Context(), coordinator, 1, "verify", VerifyRequest{})
			if resp.Valid || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Expected %q, got: %+v, error %v", tc.want, resp, err)
			}
		})
	}
}

// TestReadPostRejects tests the answers to a request that is not a POST and to one whose body is not JSON.
func TestReadPostRejects(t *testing.T) {
	for _, tc := range []struct {
		method, body string
		want         int
	}{
		{http.MethodGet, "{}", http.StatusMethodNotAllowed},
		{http.MethodPost, "{", http.StatusBadRequest},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), tc.method, "/round1", strings.NewReader(tc.body))
		if readPost(w, r, &RoundOneRequest{}) || w.Code != tc.want {
			t.Errorf("%s with body %q: expected a rejection with status %d, got status %d", tc.method, tc.body, tc.want, w.Code)
		}
	}
}

// TestDeserializeCommitmentsUndecodable tests that the error names the commitment and the participant.
func TestDeserializeCommitmentsUndecodable(t *testing.T) {
	suite := ristretto255_sha512.New()
	valid, undecodable := suite.Group().Generator().Bytes(), []byte{1}
	for _, tc := range []struct {
		hiding, binding []byte
		want            string
	}{
		{undecodable, valid, "hiding commitment of participant 3"},
		{valid, undecodable, "binding commitment of participant 3"},
	} {
		_, err := deserializeCommitments(suite, []SerializableCommitments{
			{Identifier: 3, HidingNonceCommitment: tc.hiding, BindingNonceCommitment: tc.binding},
		})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Expected an error for the %s, got: %v", tc.want, err)
		}
	}
}

// TestVerifySignatureBadInput tests that an unknown participant and an incomplete signature are errors.
func TestVerifySignatureBadInput(t *testing.T) {
	c := startCluster(t, 2, 3, 1, 2)
	coordinator := c.coordinator(t, addrsOf(c.nodes...))
	message := []byte("message")
	signature := signAndVerify(t, coordinator, []frost.Identifier{1, 2}, 1, message)

	for _, tc := range []struct {
		name        string
		participant frost.Identifier
		signature   frost.Signature
		want        string
	}{
		{"unknown participant, zero-value signature", 9, frost.Signature{}, "no address found for participant 9"},
		{"R missing", 1, frost.Signature{Z: signature.Z}, "signature has no R"},
		{"Z missing", 1, frost.Signature{R: signature.R}, "signature has no Z"},
		{"R is a nil pointer", 1, frost.Signature{R: (*ristretto255.Element)(nil), Z: signature.Z}, "signature has no R"},
		{"Z is a nil pointer", 1, frost.Signature{R: signature.R, Z: (*ristretto255.Scalar)(nil)}, "signature has no Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			valid, err := coordinator.VerifySignature(tc.participant, message, tc.signature)
			if valid || err == nil || err.Error() != tc.want {
				t.Errorf("Expected error %q, got: valid=%t, error %v", tc.want, valid, err)
			}
		})
	}
}

// TestCollectCancelsAndWaits tests that a failed request cancels the others, and that collect returns only after
// they have ended. In the synctest bubble a request that is never canceled is a deadlock, which fails the test.
func TestCollectCancelsAndWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		errFailed := errors.New("request failed")
		running := make(chan struct{})
		var ended atomic.Bool

		_, err := collect([]frost.Identifier{1, 2}, func(ctx context.Context, id frost.Identifier) (int, error) {
			if id == 2 {
				<-running
				return 0, errFailed
			}
			close(running)
			<-ctx.Done()
			// Give a collect that does not wait the time to return before this request ends.
			synctest.Wait()
			ended.Store(true)
			return 0, ctx.Err()
		})
		if !ended.Load() {
			t.Error("collect returned before the canceled request had ended")
		}
		if !errors.Is(err, errFailed) {
			t.Errorf("Expected the error of the failed request, got: %v", err)
		}
	})
}

// TestSignCancelsRequests tests that the failure of one node ends the HTTP request to another one.
func TestSignCancelsRequests(t *testing.T) {
	running := make(chan struct{})
	canceled := make(chan bool, 1)
	handlers := map[frost.Identifier]http.HandlerFunc{
		1: func(_ http.ResponseWriter, r *http.Request) {
			// The server notices a closed connection only after the body has been read.
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Errorf("read request body: %v", err)
			}
			close(running)
			canceled <- waitFor(r.Context().Done())
		},
		2: func(w http.ResponseWriter, _ *http.Request) {
			if !waitFor(running) {
				t.Error("The request to participant 1 did not arrive")
			}
			http.Error(w, "request failed", http.StatusInternalServerError)
		},
	}
	addrs := make(map[frost.Identifier]string, len(handlers))
	for id, handler := range handlers {
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		addrs[id] = server.Listener.Addr().String()
	}

	c := &cluster{suite: ristretto255_sha512.New(), minSigners: 2}
	_, err := sign(c.coordinator(t, addrs), []frost.Identifier{1, 2}, []byte("message"))
	if err == nil || !strings.Contains(err.Error(), "participant 2 /round1: status 500: request failed") {
		t.Errorf("Expected the failure of participant 2, got: %v", err)
	}

	select {
	case ok := <-canceled:
		if !ok {
			t.Errorf("The request to participant 1 was not canceled within %v", waitTimeout)
		}
	case <-time.After(2 * waitTimeout):
		t.Error("The handler of participant 1 did not end")
	}
}
