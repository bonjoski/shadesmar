package version

import "github.com/bonjoski/kit/buildinfo"

// Version is the canonical semantic version of shadesmar.
// Overridden at build time via -ldflags "-X github.com/bonjoski/shadesmar/pkg/version.Version=..."
var Version = "0.3.1"

// Commit and Date are optionally overridden via -ldflags at release time.
var (
	Commit = "none"
	Date   = "unknown"
)

// Info resolves structured build metadata using bonjoski/kit/buildinfo.
func Info() buildinfo.Info {
	return buildinfo.Resolve("shadesmar", Version, Commit, Date)
}
