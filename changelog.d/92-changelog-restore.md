### Fixed
- **`make changelog-assemble`** (#92) leaves the branch, the index and the
  working tree as they are until its commit is made, and then publishes the
  commit and updates the checkout with one `git merge --ff-only`. It used to
  leave `CHANGELOG.md` rewritten and the fragments staged as removed when the
  commit failed. Nothing is published when `CHANGELOG.md` or a fragment is edited
  meanwhile, when another commit is made or another branch is checked out, or
  when a commit hook changes the commit; edits stay as they are, and the command
  can be run again. When the update itself is interrupted, it lists the files
  concerned and the commands that finish or undo it. It also stops when
  `CHANGELOG.md` or a file in `changelog.d/` is not tracked
