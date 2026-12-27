### Changed
- **Error texts** (#92): every error value of `pkg/frost`,
  `pkg/frost/keystore`, `pkg/frost/security` and `pkg/frost/ciphersuite` now
  starts with its package name, for example `frost: invalid threshold` instead
  of `invalid threshold`. An error of `keystore` or `ciphersuite` that wraps
  another error of the same package names the package once. `errors.Is` and
  `errors.As` answer as before; code that compares the texts must be updated
