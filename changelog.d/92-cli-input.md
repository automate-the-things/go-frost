### Fixed
- **`frost sign --signers`** (#92) uses every identifier in the list; it used
  to read two and drop the rest. An empty, malformed or repeated identifier is
  refused
- **Participant identifiers outside 1-65535** (#92) in `--id` and `--signers`
  exit 1 with an error instead of a panic
- **`frost commit`** (#92) writes the nonces file before the commitment file,
  so a failed run no longer leaves a commitment without its nonces. When the
  commitment cannot be written, the nonces file the run created is removed
