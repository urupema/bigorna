package main

import (
	"iter"
	"strings"

	"github.com/siderolabs/talos/pkg/machinery/resources/block"
)

// isoDisks are the disks that hold an ISO, whole or in a partition: the USB stick the
// machine booted from is one, and is never offered.
func isoDisks(volumes iter.Seq[*block.DiscoveredVolume]) map[string]bool {
	found := map[string]bool{}
	for volume := range volumes {
		if spec := volume.TypedSpec(); spec.Name == "iso9660" {
			found[volume.Metadata().ID()] = true
			if spec.Parent != "" {
				found[spec.Parent] = true
			}
		}
	}
	return found
}

// installable leaves out what Talos cannot be installed on, and a disk with neither a
// serial number nor a WWID: nothing would tell it from another, and the wrong one could be
// wiped.
func installable(id string, disk *block.DiskSpec, iso map[string]bool) bool {
	return !disk.Readonly && !disk.CDROM && disk.Size > 0 && !iso[id] &&
		!strings.HasPrefix(id, "loop") && !strings.HasPrefix(id, "dm-") &&
		(disk.Serial != "" || disk.WWID != "")
}
