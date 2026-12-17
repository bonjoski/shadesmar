package version

// Version is the canonical semantic version of shadesmar.
// Overridden at build time via -ldflags "-X github.com/bonjoski/shadesmar/pkg/version.Version=..."
var Version = "0.3.0"
