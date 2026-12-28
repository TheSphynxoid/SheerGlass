package components

// Status is a state as the UI shows it: its word, and the badge kind that
// gives the word its colour and icon.
type Status struct {
	Kind BadgeKind
	Word string
}

// Badge is s as the two arguments of a Badge.
func (s Status) Badge() (BadgeKind, string) { return s.Kind, s.Word }

// Asked is s in the warning colour, its word kept: for a change that somebody
// else asks for and a person decides about, where it must stand out.
func (s Status) Asked() Status { return Status{BadgeWarn, s.Word} }

// The states, one word each: a state has the same word on every page, and a
// word the same kind. A value no page knows is StatusUnknown, never a state
// that looks fine. The API, the CLI and the store have their own values,
// which these words do not change.
var (
	StatusUnknown = Status{BadgeNeutral, "Unknown"}

	// What an app, or one of its containers, does.
	StatusNotDeployed = Status{BadgeNeutral, "Not deployed"}
	StatusRunning     = Status{BadgeOK, "Running"}
	StatusWaiting     = Status{BadgeNeutral, "Waiting"} // deployed, and no container reported yet
	StatusStarting    = Status{BadgeWarn, "Starting"}   // runs, its health check not passed yet
	StatusRestarting  = Status{BadgeWarn, "Restarting"}
	StatusUnhealthy   = Status{BadgeErr, "Unhealthy"}
	StatusCreated     = Status{BadgeWarn, "Created"} // never started
	StatusPaused      = Status{BadgeWarn, "Paused"}
	StatusExited      = Status{BadgeErr, "Exited"}
	StatusDead        = Status{BadgeErr, "Dead"}

	// Work: a deployment, a job's run, an upgrade, a backup.
	StatusQueued          = Status{BadgeNeutral, "Queued"}
	StatusRequested       = Status{BadgeAccent, "Requested"}
	StatusDeploying       = Status{BadgeAccent, "Deploying"}
	StatusInProgress      = Status{BadgeAccent, "In progress"} // a run; Running is an app that is up
	StatusDownloading     = Status{BadgeAccent, "Downloading"}
	StatusReleaseVerified = Status{BadgeAccent, "Release verified"} // the upgrade itself is still to come
	StatusUpgrading       = Status{BadgeAccent, "Upgrading"}
	StatusDone            = Status{BadgeOK, "Done"}
	StatusFailed          = Status{BadgeErr, "Failed"}
	StatusTimedOut        = Status{BadgeErr, "Timed out"}
	StatusStopped         = Status{BadgeWarn, "Stopped"}
	StatusSkipped         = Status{BadgeNeutral, "Skipped"}
	StatusRolledBack      = Status{BadgeWarn, "Rolled back"}

	// A node.
	StatusOnline      = Status{BadgeOK, "Online"}
	StatusOffline     = Status{BadgeErr, "Offline"}
	StatusLoggedIn    = Status{BadgeOK, "Logged in"}
	StatusNotLoggedIn = Status{BadgeWarn, "Not logged in"}

	// A disk that fills: at 95% it is StatusCritical.
	StatusNearlyFull = Status{BadgeWarn, "Nearly full"}

	// The public entry's certificate, and SheerGlass's own release.
	StatusValid           = Status{BadgeOK, "Valid"}
	StatusExpiresSoon     = Status{BadgeWarn, "Expires soon"}
	StatusExpired         = Status{BadgeErr, "Expired"}
	StatusNewest          = Status{BadgeOK, "Newest"}
	StatusUpdateAvailable = Status{BadgeWarn, "Update available"}

	// What the backups protect.
	StatusProtected  = Status{BadgeOK, "Protected off-box"}
	StatusOnBoxOnly  = Status{BadgeWarn, "On-box only"}
	StatusUnverified = Status{BadgeWarn, "Unverified"}
	StatusStale      = Status{BadgeWarn, "Stale"}
	StatusNeverRun   = Status{BadgeWarn, "Never run"}

	// An audit log, as its check found it. A log intact since a break that an
	// operator accepted never shows Intact alone.
	StatusIntact           = Status{BadgeOK, "Intact"}
	StatusIntactSinceBreak = Status{BadgeWarn, "Intact since a break"}
	StatusBroken           = Status{BadgeErr, "Broken"}
	StatusCantBeChecked    = Status{BadgeWarn, "Can’t be checked"}

	// A setting, or a resource's backup.
	StatusOn  = Status{BadgeOK, "On"}
	StatusOff = Status{BadgeNeutral, "Off"}

	// A hostname and its DNS record.
	StatusInUse      = Status{BadgeOK, "In use"}
	StatusNotInUse   = Status{BadgeNeutral, "Not in use"} // a host assigned to an organisation
	StatusUnused     = Status{BadgeWarn, "Unused"}        // a record or route left behind
	StatusAssigned   = Status{BadgeNeutral, "Assigned"}
	StatusNotManaged = Status{BadgeNeutral, "Not managed"}

	// An account's email address and its authenticator.
	StatusVerified       = Status{BadgeOK, "Verified"}
	StatusNotVerified    = Status{BadgeWarn, "Not verified"}
	StatusWaitingForCode = Status{BadgeWarn, "Waiting for the code"}
	StatusConfirmed      = Status{BadgeOK, "Confirmed"}
	StatusNotConfirmed   = Status{BadgeWarn, "Not confirmed"}

	// What a deploy does to a service.
	StatusChanged = Status{BadgeAccent, "Changed"}
	StatusAdded   = Status{BadgeOK, "Added"}
	StatusRemoved = Status{BadgeWarn, "Removed"}
	StatusSame    = Status{BadgeNeutral, "Same"}
	StatusNoImage = Status{BadgeErr, "No image"}

	// Who may reach an exposed service: anyone, only who passes its list, or
	// its gate is closed (gate-closed: the tokens its list names are refused).
	StatusEverybody     = Status{BadgeNeutral, "Everybody"}
	StatusLimited       = Status{BadgeOK, "Limited"}
	StatusClosed        = Status{BadgeErr, "Closed"}
	StatusTokensRefused = Status{BadgeWarn, "Tokens refused"}

	// How grave a notification is.
	StatusCritical = Status{BadgeErr, "Critical"}
	StatusWarning  = Status{BadgeWarn, "Warning"}
	StatusInfo     = Status{BadgeNeutral, "Info"}
)

// Statuses are all of them.
var Statuses = []Status{
	StatusUnknown,
	StatusNotDeployed, StatusRunning, StatusWaiting, StatusStarting, StatusRestarting, StatusUnhealthy,
	StatusCreated, StatusPaused, StatusExited, StatusDead,
	StatusQueued, StatusRequested, StatusDeploying, StatusInProgress, StatusDownloading, StatusReleaseVerified,
	StatusUpgrading, StatusDone, StatusFailed, StatusTimedOut, StatusStopped, StatusSkipped, StatusRolledBack,
	StatusOnline, StatusOffline, StatusLoggedIn, StatusNotLoggedIn,
	StatusNearlyFull, StatusValid, StatusExpiresSoon, StatusExpired, StatusNewest, StatusUpdateAvailable,
	StatusProtected, StatusOnBoxOnly, StatusUnverified, StatusStale, StatusNeverRun,
	StatusIntact, StatusIntactSinceBreak, StatusBroken, StatusCantBeChecked,
	StatusOn, StatusOff,
	StatusInUse, StatusNotInUse, StatusUnused, StatusAssigned, StatusNotManaged,
	StatusVerified, StatusNotVerified, StatusWaitingForCode, StatusConfirmed, StatusNotConfirmed,
	StatusChanged, StatusAdded, StatusRemoved, StatusSame, StatusNoImage,
	StatusEverybody, StatusLimited, StatusClosed, StatusTokensRefused,
	StatusCritical, StatusWarning, StatusInfo,
}
