### Changed
- **`make lint`, `make gosec`, `make govulncheck` and `make staticcheck`** (#92)
  install a pinned version of each tool instead of the latest one. The
  golangci-lint, gosec and govulncheck versions are those CI uses. Each target
  runs the copy it installed, also when `GOBIN` is set, and stops when neither
  `GOBIN` nor `GOPATH` gives a directory to install to
- **`make test`** (#92) also runs the tests of `./cmd/...`, with the same
  packages and timeout as the CI Unit Tests job
