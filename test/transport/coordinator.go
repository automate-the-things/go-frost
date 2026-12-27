//go:build integration

package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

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
			// A transport of its own, so that closing its idle connections affects no other client.
			Transport: &http.Transport{},
			Timeout:   30 * time.Second,
		},
	}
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

// VerifySignature verifies a signature by querying a node.
func (nc *NetworkCoordinator) VerifySignature(
	participantID frost.Identifier,
	message []byte,
	signature frost.Signature,
) (bool, error) {
	resp, err := post[VerifyResponse](context.Background(), nc, participantID, "verify", VerifyRequest{
		Message:        message,
		SignatureR:     signature.R.Bytes(),
		SignatureZ:     signature.Z.Bytes(),
		GroupPublicKey: nc.groupPublicKey,
	})
	return resp.Valid, err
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
// The client's timeout bounds the whole exchange.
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

	addr, exists := nc.nodeAddrs[participantID]
	if !exists {
		return result, fmt.Errorf("no address found for participant %d", participantID)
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
	respBody, err := io.ReadAll(resp.Body)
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
