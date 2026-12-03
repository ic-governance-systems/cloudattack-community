package version

// These variables are injected by the release build. Local builds identify
// themselves honestly as development snapshots instead of claiming a tag.
var (
	Current   = "dev"
	Revision  = "unknown"
	BuildDate = "unknown"
)
