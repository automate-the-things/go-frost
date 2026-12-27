# Dockerfile for FROST distributed transport tests
# The container runs the integration tests that sign over HTTP. All nodes run in
# the one test process, on loopback ports.

FROM golang:1.27.5-alpine AS builder

# Install build dependencies including gcc for CGO (required for race detector)
RUN apk add --no-cache git make gcc musl-dev

# Set working directory
WORKDIR /build

# Copy go module files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Compile the tests, so that a compile error fails the image build. The final
# stage does not use the binary.
RUN CGO_ENABLED=1 go test -c -tags=integration -race -o /transport-test ./test/transport/

# Final stage
FROM golang:1.27.5-alpine

# Install runtime dependencies including gcc for race detector
RUN apk add --no-cache ca-certificates gcc musl-dev

# Set working directory
WORKDIR /app

# Copy source from builder
COPY --from=builder /build /app

# Run transport tests with CGO enabled
ENV CGO_ENABLED=1
CMD ["go", "test", "-v", "-race", "-timeout", "300s", "-tags=integration", "./test/transport/"]
