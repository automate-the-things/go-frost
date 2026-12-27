### Fixed
- **`make changelog-assemble`** (#92) restores `CHANGELOG.md` and the
  `changelog.d/` fragments when the commit fails or the run is interrupted, so
  the command can be run again. It used to leave them rewritten and staged
