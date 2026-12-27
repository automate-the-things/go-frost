### Fixed
- **`frost sign --signers`** (#92) uses every identifier in the list; it used
  to read two and drop the rest. An empty, malformed or repeated identifier is
  refused, and the order of the list does not matter
- **Participant identifiers outside 1-65535** (#92) in `--id` and `--signers`
  exit 1 with an error instead of a panic, and so does an `--id` that is not a
  number
- **`frost commit`** (#92) writes the nonces file before the commitment file,
  so a failed run no longer leaves a commitment without its nonces. It now
  refuses an existing nonces or commitment file instead of overwriting it, and
  `--output` and `--nonces` must be different files. A failed run names the
  files it created
