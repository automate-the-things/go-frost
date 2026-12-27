### Fixed
- **`frost sign --signers`** (#92) uses every identifier in the list; it used
  to read two and drop the rest. An empty, malformed or repeated identifier is
  refused, and the order of the list does not matter
- **Participant identifiers outside 1-65535** (#92) in `--id` and `--signers`
  exit 1 with an error instead of a panic, and so does an `--id` that is not a
  number
- **`frost commit`** (#92) creates both files empty, stores the nonces and only
  then writes the commitment, so a failed run no longer leaves a commitment
  without its nonces. A failed run removes the files it created and names any
  file that stays. An existing nonces or commitment file is refused instead of
  overwritten, and `--output` and `--nonces` must be different files, however
  the paths are written
