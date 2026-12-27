### Changed
- **`make lint`** (#51) also runs actionlint over `.github/workflows`, and so
  does the CI Lint job
- **`make trivy`, `make trivy-image` and `make security`** (#51) fail when
  trivy or docker is not installed. They used to skip the scan and pass
