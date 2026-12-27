### Fixed
- **`make changelog-assemble`** (#92) leaves the branch, the index and the
  working tree as they are until its commit is made. It used to leave
  `CHANGELOG.md` rewritten and the fragments staged as removed when the commit
  failed. The commit, and the commit hooks, now run in a temporary worktree that
  holds the prepared files. The branch is then locked while the index and the
  files are updated, and moves last; when that is interrupted or fails, what was
  written is put back and the command can be run again at once. Nothing is
  published when `CHANGELOG.md` or a fragment is edited meanwhile, when another
  commit is made or another branch is checked out, or when a commit hook changes
  the content or the subject of the commit; edits stay as they are. Fragment
  names with quotes, backslashes or other special characters are read literally.
  It also stops when `CHANGELOG.md` or a file in `changelog.d/` is not tracked
