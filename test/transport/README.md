# FROST Transport Tests

> **Status: REFERENCE** · Last verified: 2026-12-27
> The tests in `test/transport`: what they cover, how to run them and the HTTP protocol they use.

These tests run the two FROST signing rounds over HTTP. Each participant is an HTTP server with its own key package and its own loopback port. All servers and the coordinator run inside the one test process, so the tests exercise the protocol and its serialization over real connections, not separate machines.

Key generation does not go over the network: each test calls `GenerateKeys` (a trusted dealer) and hands every node its key package. All tests use the FROST(ristretto255, SHA-512) ciphersuite.

## Files

| File | Holds |
|---|---|
| `node.go` | `Node`, the participant's HTTP server, and the request and response types |
| `coordinator.go` | `NetworkCoordinator`, which collects commitments and signature shares, aggregates the signature, and asks a node to verify it |
| `transport_test.go` | The tests |
| `Dockerfile` | The image `make test-transport` builds and runs |

The Go files carry the `integration` build tag. Without `-tags=integration`, Go leaves them out of the build.

## Tests

| Test | Covers |
|---|---|
| `TestDistributedSigning2of3` | 2-of-3 signing; the signature fails to verify for a different message |
| `TestDistributedSigning3of5` | 3-of-5 signing |
| `TestLargeScaleDistributed` | 5-of-7 signing |
| `TestMultipleDistributedSessions` | Five concurrent signing sessions on the same nodes |
| `TestSessionIsolation` | Two coordinators signing different messages in parallel |
| `TestDifferentParticipantCombinations` | All six signer pairs of a 2-of-4 group |
| `TestNodeFailureHandling` | Signing fails when a chosen signer is unreachable and succeeds with the available nodes |
| `TestNetworkTimeout` | Signing works after an attempt with a one-nanosecond client timeout; the test logs, and does not fail, if that attempt succeeds |

## Running the tests

Run these from the repository root.

| Command | Runs |
|---|---|
| `make integration-test` | The suite on the host. CI runs this target. |
| `make test-transport` | The suite in Docker, with `-v` |

Both use the race detector and a 300-second timeout.

To run one test on the host:

```bash
go test -tags=integration -race -v -run TestSessionIsolation ./test/transport/
```

`make test-transport` is the same as:

```bash
docker build -t go-frost-transport:latest -f test/transport/Dockerfile .
docker run --rm go-frost-transport:latest
```

The container compiles and runs the tests when it starts, and downloads the Go modules then, so `docker run` needs network access.

### Adding a test

1. Write the test in `transport_test.go`. The file already has the `integration` build tag.
2. Create the key packages with `GenerateKeys`, and one `NewNode` for each participant on `127.0.0.1:0` (see [Ports](#ports)).
3. Call `Start` on each node and defer its `Stop`.
4. Create the coordinator with `NewNetworkCoordinator`. Take the addresses from `addrsOf`, after `Start`. For a peer that must be unreachable, use `unusedAddr`.
5. Call `Sign`, then `VerifySignature` on a node, and check both results.
6. Add the test to the table above.

### Requirements

- On the host: Go 1.27.2 or later, and cgo with a C compiler for the race detector.
- In Docker: Docker only. The image is built from `golang:1.27.5-alpine` and installs the C compiler.

### Ports

No port is fixed. Nodes listen on `127.0.0.1:0`, the operating system picks a free port, and `Node.Addr` returns the address after `Start`. Several runs can share a machine.

## HTTP protocol

Request bodies are JSON. Successful responses are JSON too, except from `/health`. Error responses are plain text. Byte values, such as the message and the commitments, are base64 strings in the JSON. The field names are in the request and response types in `node.go`.

`/round1`, `/round2` and `/verify` accept only `POST` and answer any other method with status 405.

| Endpoint | Request | Response |
|---|---|---|
| `/round1` | Session ID | The session ID, the node's identifier and its two nonce commitments |
| `/round2` | Session ID, message, commitment list | The node's identifier and signature share |
| `/verify` | Message, signature (`R` and `z` as separate fields), group public key | `valid`, and `error` when verification fails |
| `/health` | None | `OK` as plain text |

The coordinator contacts all signers of a round concurrently, and one failed request fails the signing. Its HTTP client times out after 30 seconds. Any node can answer `/verify`, whether or not it signed.

The servers use plain HTTP with no authentication. They are test code: an application needs its own authenticated transport (see [participant authentication](../../docs/participant-authentication/user.md)). It must also use each nonce for one signature only, keep it private and discard it afterwards.
