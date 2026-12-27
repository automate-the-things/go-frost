### Fixed
- **`InMemoryReputationTracker.GetMisbehaviorHistory`** (#92) returns an empty
  list, not `ErrParticipantNotFound`, for a tracked participant without
  records: one excluded manually, or one whose records were all removed by
  `CleanupOldRecords`. An unknown participant still gets
  `ErrParticipantNotFound`
- **`MemoryStorage.GetSecret`** (#92) no longer loses a value written through
  `Put` when copying it for the caller fails. The value stays in protected
  memory with its expiration, and the error is still returned
