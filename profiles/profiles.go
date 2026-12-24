// Package profiles is the catalog of brig's profiles, which brig installs from its repository.
package profiles

import "embed"

//go:embed *.yaml
var files embed.FS

// Has says whether the catalog has the profile name.
func Has(name string) bool {
	_, err := files.Open(name + ".yaml")
	return err == nil
}
