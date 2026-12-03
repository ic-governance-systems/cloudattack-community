package cli

import (
	"fmt"

	"cloudattack-community/internal/version"
)

var Version = version.Current

func runVersion() {
	fmt.Printf("cloudattack version %s (revision %s, built %s)\n", Version, version.Revision, version.BuildDate)
}
