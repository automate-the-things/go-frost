//go:build integration

// Package transport tests the FROST signing rounds over HTTP. Every participant is an HTTP server on its own
// loopback port. The servers and the coordinator run in one test process.
package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

// lifecycleTimeout is the default bound of the startup in Start and of the graceful shutdown in Stop.
const lifecycleTimeout = 5 * time.Second

// Node represents a FROST participant node that exposes HTTP endpoints
// for participating in distributed signing protocols.
type Node struct {
	id          frost.Identifier
	addr        string // replaced by Start with the bound address
	suite       ciphersuite.Ciphersuite
	keyPackage  frost.KeyPackage
	participant signing.Participant
	server      *http.Server
	listener    net.Listener // set by Start

	// listen binds the listener in Start. Tests replace it to hold or fail the bind.
	listen func(ctx context.Context, network, address string) (net.Listener, error)

	// startupTimeout bounds the bind and the readiness check in Start.
	startupTimeout time.Duration

	// shutdownTimeout bounds the graceful shutdown in Stop.
	shutdownTimeout time.Duration

	// served is set when Start begins. It is closed when the serving goroutine has ended, or when the bind has failed;
	// serveErr is set before that. A failed bind also resets served, so that Start may be called again.
	served   chan struct{}
	serveErr error

	// stopped is set by the first Stop. A node that has not started by then never binds.
	stopped bool

	// Session management
	sessions map[string]*NodeSession

	// mu guards sessions, addr, listener, served and stopped.
	mu sync.RWMutex
}

// NodeSession represents a signing session on a node.
type NodeSession struct {
	sessionID   string
	nonces      frost.SigningNonces
	commitments frost.SigningCommitments
	createdAt   time.Time
}

// NewNode creates a new FROST participant node.
func NewNode(id frost.Identifier, addr string, suite ciphersuite.Ciphersuite, keyPackage frost.KeyPackage) *Node {
	node := &Node{
		id:          id,
		addr:        addr,
		suite:       suite,
		keyPackage:  keyPackage,
		participant: signing.NewParticipant(keyPackage, suite),
		sessions:    make(map[string]*NodeSession),
		listen:      new(net.ListenConfig).Listen,

		startupTimeout:  lifecycleTimeout,
		shutdownTimeout: lifecycleTimeout,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/round1", node.handleRoundOne)
	mux.HandleFunc("/round2", node.handleRoundTwo)
	mux.HandleFunc("/verify", node.handleVerify)
	mux.HandleFunc("/health", node.handleHealth)

	node.server = &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	return node
}

// Addr returns the address the node is actually listening on. It is only
// meaningful after a successful Start: when the node is constructed with port
// 0 the real port is not known until the listener is bound.
func (n *Node) Addr() string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.addr
}

// Start binds the node's listener, serves on it in a background goroutine and
// returns once the node has answered GET /health.
//
// The bind is synchronous, so a port conflict fails here with the address in
// the error. A readiness check alone could not tell this node's server from
// another process that already holds the port.
//
// A node starts once: a further call returns an error and leaves the node as it
// is, also while the first call still runs. After a failed bind, Start may be
// called again. A node that has been stopped does not start.
//
// Start returns once ctx ends. A node that fails to start is shut down first,
// which takes up to shutdownTimeout longer.
//
// Stop may be called at the same time. The node then ends stopped, and Start
// returns an error if its readiness check did not come through before that.
func (n *Node) Start(ctx context.Context) error {
	// Announce the startup before the bind, so that Stop waits for the listener from here on.
	served := make(chan struct{})
	n.mu.Lock()
	started, stopped := n.served != nil, n.stopped
	if !started && !stopped {
		n.served = served
	}
	n.mu.Unlock()
	if started {
		return fmt.Errorf("node %d: already started", n.id)
	}
	if stopped {
		return fmt.Errorf("node %d: already stopped", n.id)
	}

	startCtx, cancel := context.WithTimeout(ctx, n.startupTimeout)
	defer cancel()

	ln, err := n.listen(startCtx, "tcp", n.server.Addr)
	if err != nil {
		n.mu.Lock()
		n.served = nil
		n.mu.Unlock()
		close(served)
		return fmt.Errorf("node %d: listen on %s: %w", n.id, n.server.Addr, err)
	}

	// Record the bound address: with port 0 the kernel picks the port, and
	// that resolved value is what peers must be told to dial.
	n.mu.Lock()
	n.addr = ln.Addr().String()
	n.listener = ln
	n.mu.Unlock()

	go func() {
		defer close(served)
		if err := n.server.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			n.serveErr = fmt.Errorf("node %d: serve: %w", n.id, err)
		}
	}()

	// The bound listener queues connections until Serve accepts them, so one
	// request is enough: it waits for the server and needs no retry.
	if err := n.checkHealth(startCtx); err != nil {
		// The shutdown must also run when ctx has ended.
		return errors.Join(fmt.Errorf("node %d: health check on %s: %w", n.id, n.Addr(), err), n.Stop(context.WithoutCancel(ctx)))
	}
	return nil
}

// noRedirect is a CheckRedirect function that makes a client return a redirect as the response.
func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// checkHealth requests /health once, on a connection that is not kept open. A redirect is a failed check.
func (n *Node) checkHealth(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s/health", n.Addr()), http.NoBody)
	if err != nil {
		return err
	}
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: noRedirect,
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	if err := errors.Join(err, resp.Body.Close()); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// Stop shuts the HTTP server down and waits for the serving goroutine to end. If Start is still binding the listener,
// Stop waits for that too, so the port is free once Stop has returned without an error.
// Connections still open after shutdownTimeout, or when ctx ends, are closed and reported as an error.
// If ctx ends before the serving goroutine, Stop returns an error; a Start that is still running then ends the node.
func (n *Node) Stop(ctx context.Context) error {
	n.mu.Lock()
	n.stopped = true
	served := n.served
	n.mu.Unlock()

	shutdownCtx, cancel := context.WithTimeout(ctx, n.shutdownTimeout)
	defer cancel()

	var errs []error
	if err := n.server.Shutdown(shutdownCtx); err != nil {
		errs = append(errs, fmt.Errorf("node %d: shutdown: %w", n.id, err), n.server.Close())
	}

	// A listener that Start binds only now cannot serve: Serve closes it and returns.
	if served != nil {
		select {
		case <-served:
			errs = append(errs, n.serveErr)
		case <-ctx.Done():
			errs = append(errs, fmt.Errorf("node %d: wait for the server to end: %w", n.id, ctx.Err()))
		}
	}
	return errors.Join(errs...)
}

// RoundOneRequest represents a request to initiate round one.
type RoundOneRequest struct {
	SessionID string `json:"session_id"`
}

// RoundOneResponse represents the response from round one.
type RoundOneResponse struct {
	SessionID   string                  `json:"session_id"`
	Identifier  frost.Identifier        `json:"identifier"`
	Commitments SerializableCommitments `json:"commitments"`
}

// RoundTwoRequest represents a request to perform round two.
type RoundTwoRequest struct {
	SessionID      string                    `json:"session_id"`
	Message        []byte                    `json:"message"`
	CommitmentList []SerializableCommitments `json:"commitment_list"`
}

// RoundTwoResponse represents the response from round two.
type RoundTwoResponse struct {
	Identifier     frost.Identifier `json:"identifier"`
	SignatureShare []byte           `json:"signature_share"`
}

// VerifyRequest represents a signature verification request.
type VerifyRequest struct {
	Message        []byte `json:"message"`
	SignatureR     []byte `json:"signature_r"`
	SignatureZ     []byte `json:"signature_z"`
	GroupPublicKey []byte `json:"group_public_key"`
}

// VerifyResponse represents a signature verification response.
type VerifyResponse struct {
	Valid bool   `json:"valid"`
	Error string `json:"error,omitempty"`
}

// SerializableCommitments represents commitments in a serializable format.
type SerializableCommitments struct {
	Identifier             frost.Identifier `json:"identifier"`
	HidingNonceCommitment  []byte           `json:"hiding_nonce_commitment"`
	BindingNonceCommitment []byte           `json:"binding_nonce_commitment"`
}

// deserializeCommitments decodes the commitments of a signing session.
func deserializeCommitments(suite ciphersuite.Ciphersuite, commitments []SerializableCommitments) (frost.CommitmentList, error) {
	list := make(frost.CommitmentList, len(commitments))
	for i, sc := range commitments {
		hiding, err := suite.Group().DeserializeElement(sc.HidingNonceCommitment)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize hiding commitment of participant %d: %w", sc.Identifier, err)
		}

		binding, err := suite.Group().DeserializeElement(sc.BindingNonceCommitment)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize binding commitment of participant %d: %w", sc.Identifier, err)
		}

		list[i] = frost.SigningCommitments{
			Identifier:             sc.Identifier,
			HidingNonceCommitment:  hiding,
			BindingNonceCommitment: binding,
		}
	}
	return list, nil
}

// readPost decodes the JSON body of a POST request into req. If it cannot, it answers the request and returns false.
func readPost(w http.ResponseWriter, r *http.Request, req any) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if err := json.NewDecoder(r.Body).Decode(req); err != nil {
		http.Error(w, fmt.Sprintf("Invalid request: %v", err), http.StatusBadRequest)
		return false
	}
	return true
}

// writeJSON answers a request with resp as JSON.
func (n *Node) writeJSON(w http.ResponseWriter, resp any) {
	body, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to marshal response: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	n.write(w, body)
}

// write sends a response body. A failure means the client has gone, so it can only be logged.
func (n *Node) write(w http.ResponseWriter, body []byte) {
	if _, err := w.Write(body); err != nil {
		log.Printf("node %d: write response: %v", n.id, err)
	}
}

// handleRoundOne handles round one requests.
func (n *Node) handleRoundOne(w http.ResponseWriter, r *http.Request) {
	var req RoundOneRequest
	if !readPost(w, r, &req) {
		return
	}

	// Generate nonces and commitments
	nonces, commitments, err := n.participant.RoundOne()
	if err != nil {
		http.Error(w, fmt.Sprintf("Round one failed: %v", err), http.StatusInternalServerError)
		return
	}

	// Store session
	n.mu.Lock()
	n.sessions[req.SessionID] = &NodeSession{
		sessionID:   req.SessionID,
		nonces:      nonces,
		commitments: commitments,
		createdAt:   time.Now(),
	}
	n.mu.Unlock()

	n.writeJSON(w, RoundOneResponse{
		SessionID:  req.SessionID,
		Identifier: n.id,
		Commitments: SerializableCommitments{
			Identifier:             commitments.Identifier,
			HidingNonceCommitment:  commitments.HidingNonceCommitment.Bytes(),
			BindingNonceCommitment: commitments.BindingNonceCommitment.Bytes(),
		},
	})
}

// handleRoundTwo handles round two requests.
func (n *Node) handleRoundTwo(w http.ResponseWriter, r *http.Request) {
	var req RoundTwoRequest
	if !readPost(w, r, &req) {
		return
	}

	// Take the session out, so that its nonces serve one request only
	n.mu.Lock()
	session, exists := n.sessions[req.SessionID]
	delete(n.sessions, req.SessionID)
	n.mu.Unlock()

	if !exists {
		http.Error(w, "Session not found", http.StatusNotFound)
		return
	}

	commitmentList, err := deserializeCommitments(n.suite, req.CommitmentList)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Generate signature share
	share, err := n.participant.RoundTwo(session.nonces, req.Message, commitmentList)
	if err != nil {
		http.Error(w, fmt.Sprintf("Round two failed: %v", err), http.StatusInternalServerError)
		return
	}

	n.writeJSON(w, RoundTwoResponse{
		Identifier:     share.Identifier,
		SignatureShare: share.SignatureShare.Bytes(),
	})
}

// handleVerify handles signature verification requests. A signature or key that cannot be
// decoded is answered with status 400, so the client can tell it from a failed verification.
func (n *Node) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req VerifyRequest
	if !readPost(w, r, &req) {
		return
	}

	sigR, err := n.suite.Group().DeserializeElement(req.SignatureR)
	if err != nil {
		http.Error(w, fmt.Sprintf("Invalid signature R: %v", err), http.StatusBadRequest)
		return
	}

	sigZ, err := n.suite.Group().DeserializeScalar(req.SignatureZ)
	if err != nil {
		http.Error(w, fmt.Sprintf("Invalid signature Z: %v", err), http.StatusBadRequest)
		return
	}

	groupPubKey, err := n.suite.Group().DeserializeElement(req.GroupPublicKey)
	if err != nil {
		http.Error(w, fmt.Sprintf("Invalid group public key: %v", err), http.StatusBadRequest)
		return
	}

	aggregator := signing.NewAggregator(n.suite, 2) // minSigners doesn't matter for verification
	resp := VerifyResponse{Valid: true}
	if err := aggregator.Verify(req.Message, frost.Signature{R: sigR, Z: sigZ}, groupPubKey); err != nil {
		resp = VerifyResponse{Error: err.Error()}
	}
	n.writeJSON(w, resp)
}

// handleHealth handles health check requests.
func (n *Node) handleHealth(w http.ResponseWriter, _ *http.Request) {
	n.write(w, []byte("OK"))
}
