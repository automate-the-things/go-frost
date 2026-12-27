//go:build integration

package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"time"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

// maxResponseSize is the largest response body, in bytes, that a coordinator accepts. The largest answer of this
// protocol is one of round 1, with a session ID and two commitments. It stays below 1 KiB.
const maxResponseSize = 64 << 10

// errResponseTooLarge reports a response body of more than maxResponseSize bytes.
var errResponseTooLarge = fmt.Errorf("response is longer than %d bytes", maxResponseSize)

// NetworkCoordinator orchestrates distributed FROST signing over HTTP.
type NetworkCoordinator struct {
	suite          ciphersuite.Ciphersuite
	nodeAddrs      map[frost.Identifier]string
	groupPublicKey []byte
	minSigners     uint32
	client         *http.Client
}

// NewNetworkCoordinator creates a new network coordinator.
func NewNetworkCoordinator(
	suite ciphersuite.Ciphersuite,
	nodeAddrs map[frost.Identifier]string,
	groupPublicKey []byte,
	minSigners uint32,
) *NetworkCoordinator {
	return &NetworkCoordinator{
		suite:          suite,
		nodeAddrs:      nodeAddrs,
		groupPublicKey: groupPublicKey,
		minSigners:     minSigners,
		client: &http.Client{
			Transport:     newTransport(),
			CheckRedirect: noRedirect,
			Timeout:       30 * time.Second,
		},
	}
}

// newTransport returns a transport of its own for a coordinator, so that closing its idle connections affects no other
// client. It is a clone of the default transport and keeps its limits, such as the idle timeout. If the process has
// replaced the default transport by another type, it is a new transport with an idle timeout.
func newTransport() *http.Transport {
	if transport, ok := http.DefaultTransport.(*http.Transport); ok {
		return transport.Clone()
	}
	return &http.Transport{IdleConnTimeout: 90 * time.Second}
}

// Sign orchestrates a complete distributed signing session.
func (nc *NetworkCoordinator) Sign(participantIDs []frost.Identifier, message []byte) (frost.Signature, error) {
	// Random, so that sessions started at the same instant do not share an ID
	sessionID := rand.Text()

	// Round 1: Collect commitments from all participants
	commitments, err := nc.collectCommitments(sessionID, participantIDs)
	if err != nil {
		return frost.Signature{}, fmt.Errorf("failed to collect commitments: %w", err)
	}

	// Sort commitments by identifier
	sort.Slice(commitments, func(i, j int) bool {
		return commitments[i].Identifier < commitments[j].Identifier
	})

	// Round 2: Collect signature shares from all participants
	shares, err := nc.collectSignatureShares(sessionID, participantIDs, message, commitments)
	if err != nil {
		return frost.Signature{}, fmt.Errorf("failed to collect signature shares: %w", err)
	}

	// Deserialize signature shares
	signatureShares := make([]frost.SignatureShare, len(shares))
	for i, share := range shares {
		z, err := nc.suite.Group().DeserializeScalar(share.SignatureShare)
		if err != nil {
			return frost.Signature{}, fmt.Errorf("failed to deserialize signature share %d: %w", i, err)
		}
		signatureShares[i] = frost.SignatureShare{
			Identifier:     share.Identifier,
			SignatureShare: z,
		}
	}

	// Deserialize commitments for aggregation
	frostCommitments, err := deserializeCommitments(nc.suite, commitments)
	if err != nil {
		return frost.Signature{}, err
	}

	// Deserialize group public key
	groupPubKey, err := nc.suite.Group().DeserializeElement(nc.groupPublicKey)
	if err != nil {
		return frost.Signature{}, fmt.Errorf("failed to deserialize group public key: %w", err)
	}

	// Aggregate signature shares
	aggregator := signing.NewAggregator(nc.suite, nc.minSigners)
	signature, err := aggregator.Aggregate(groupPubKey, frostCommitments, message, signatureShares)
	if err != nil {
		return frost.Signature{}, fmt.Errorf("failed to aggregate signature: %w", err)
	}

	return signature, nil
}

// collectCommitments collects commitments from all participants in round one.
func (nc *NetworkCoordinator) collectCommitments(sessionID string, participantIDs []frost.Identifier) ([]SerializableCommitments, error) {
	return collect(participantIDs, func(ctx context.Context, id frost.Identifier) (SerializableCommitments, error) {
		resp, err := post[RoundOneResponse](ctx, nc, id, "round1", RoundOneRequest{SessionID: sessionID})
		return resp.Commitments, err
	})
}

// collectSignatureShares collects signature shares from all participants in round two.
func (nc *NetworkCoordinator) collectSignatureShares(
	sessionID string,
	participantIDs []frost.Identifier,
	message []byte,
	commitments []SerializableCommitments,
) ([]RoundTwoResponse, error) {
	req := RoundTwoRequest{
		SessionID:      sessionID,
		Message:        message,
		CommitmentList: commitments,
	}
	return collect(participantIDs, func(ctx context.Context, id frost.Identifier) (RoundTwoResponse, error) {
		return post[RoundTwoResponse](ctx, nc, id, "round2", req)
	})
}

// VerifySignature verifies a signature by querying a node. An unknown participant and a signature without R or Z
// are errors, and no request is sent for them.
func (nc *NetworkCoordinator) VerifySignature(
	participantID frost.Identifier,
	message []byte,
	signature frost.Signature,
) (bool, error) {
	if _, err := nc.addrOf(participantID); err != nil {
		return false, err
	}
	if isNil(signature.R) {
		return false, errors.New("signature has no R")
	}
	if isNil(signature.Z) {
		return false, errors.New("signature has no Z")
	}

	resp, err := post[VerifyResponse](context.Background(), nc, participantID, "verify", VerifyRequest{
		Message:        message,
		SignatureR:     signature.R.Bytes(),
		SignatureZ:     signature.Z.Bytes(),
		GroupPublicKey: nc.groupPublicKey,
	})
	return resp.Valid, err
}

// isNil reports whether a signature component is missing: a nil interface, or an interface that holds a nil pointer.
func isNil(component any) bool {
	v := reflect.ValueOf(component)
	return !v.IsValid() || v.Kind() == reflect.Pointer && v.IsNil()
}

// addrOf returns the address of a participant node.
func (nc *NetworkCoordinator) addrOf(participantID frost.Identifier) (string, error) {
	addr, exists := nc.nodeAddrs[participantID]
	if !exists {
		return "", fmt.Errorf("no address found for participant %d", participantID)
	}
	return addr, nil
}

// collect calls request for all participants concurrently and returns the results in the order of participantIDs.
// The first failure cancels the other requests. collect returns only when every request has ended.
func collect[T any](
	participantIDs []frost.Identifier,
	request func(context.Context, frost.Identifier) (T, error),
) ([]T, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	results := make([]T, len(participantIDs))
	errs := make(chan error, len(participantIDs))
	for i, id := range participantIDs {
		go func() {
			var err error
			results[i], err = request(ctx, id)
			errs <- err
		}()
	}

	// Keep the first error: the later ones can be the result of the cancellation.
	var firstErr error
	for range participantIDs {
		if err := <-errs; err != nil && firstErr == nil {
			firstErr = err
			cancel()
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}

// post sends req as JSON to an endpoint of a participant node and decodes the JSON response.
// The client's timeout bounds the whole exchange. A redirect is not followed and is an error. A response of more than maxResponseSize bytes is an error.
func post[T any](
	ctx context.Context,
	nc *NetworkCoordinator,
	participantID frost.Identifier,
	endpoint string,
	req any,
) (T, error) {
	var result T
	fail := func(action string, err error) (T, error) {
		var zero T
		return zero, fmt.Errorf("participant %d /%s: %s: %w", participantID, endpoint, action, err)
	}

	addr, err := nc.addrOf(participantID)
	if err != nil {
		return result, err
	}

	body, err := json.Marshal(req)
	if err != nil {
		return fail("marshal request", err)
	}

	url := fmt.Sprintf("http://%s/%s", addr, endpoint)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fail("create request", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := nc.client.Do(httpReq)
	if err != nil {
		return fail("send request", err)
	}
	// One byte more than the limit tells an answer that is too long from one of exactly the limit.
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err == nil && len(respBody) > maxResponseSize {
		err = errResponseTooLarge
	}
	if closeErr := resp.Body.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fail(fmt.Sprintf("read response with status %d", resp.StatusCode), err)
	}

	if resp.StatusCode != http.StatusOK {
		return result, fmt.Errorf("participant %d /%s: status %d: %s",
			participantID, endpoint, resp.StatusCode, bytes.TrimSpace(respBody))
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return fail("decode response", err)
	}
	return result, nil
}
