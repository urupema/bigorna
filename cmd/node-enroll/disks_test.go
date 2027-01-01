package main

import (
	"slices"
	"testing"

	"github.com/siderolabs/talos/pkg/machinery/resources/block"
)

func volume(id, name, parent string) *block.DiscoveredVolume {
	v := block.NewDiscoveredVolume(block.NamespaceName, id)
	v.TypedSpec().Name = name
	v.TypedSpec().Parent = parent
	return v
}

func TestTheUSBStickIsNotOffered(t *testing.T) {
	iso := isoDisks(slices.Values([]*block.DiscoveredVolume{
		volume("sda", "iso9660", ""),
		volume("sdb1", "iso9660", "sdb"),
		volume("nvme0n1", "gpt", ""),
		volume("nvme0n1p1", "vfat", "nvme0n1"),
	}))
	disk := &block.DiskSpec{Size: 1 << 30, Serial: "S"}
	for id, want := range map[string]bool{"sda": false, "sdb": false, "nvme0n1": true} {
		if got := installable(id, disk, iso); got != want {
			t.Errorf("installable(%s) = %v", id, got)
		}
	}
}

func TestOnlyADiskThatCanBeToldApartIsOffered(t *testing.T) {
	for name, test := range map[string]struct {
		id   string
		disk block.DiskSpec
		want bool
	}{
		"serial":        {"sda", block.DiskSpec{Size: 1, Serial: "S"}, true},
		"WWID":          {"sda", block.DiskSpec{Size: 1, WWID: "W"}, true},
		"neither":       {"sda", block.DiskSpec{Size: 1}, false},
		"read-only":     {"sda", block.DiskSpec{Size: 1, Serial: "S", Readonly: true}, false},
		"CD-ROM":        {"sr0", block.DiskSpec{Size: 1, Serial: "S", CDROM: true}, false},
		"empty reader":  {"sda", block.DiskSpec{Serial: "S"}, false},
		"loop device":   {"loop0", block.DiskSpec{Size: 1, Serial: "S"}, false},
		"device mapper": {"dm-0", block.DiskSpec{Size: 1, Serial: "S"}, false},
	} {
		if got := installable(test.id, &test.disk, nil); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
