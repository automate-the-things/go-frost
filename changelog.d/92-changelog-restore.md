### Fixed
- **`make changelog-assemble`** (#92) leaves the index and the working tree as
  they are until its commit is made, so it can be run again when the commit
  fails or the run is interrupted. It used to leave `CHANGELOG.md` rewritten and
  the fragments staged as removed. The commit holds only the assembled files,
  edits made while it runs are kept and named, and it stops when another commit
  is made meanwhile or when `CHANGELOG.md` or a fragment is not tracked
