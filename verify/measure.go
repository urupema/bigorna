package verify

import (
	"crypto/sha256"
	"debug/pe"
	"fmt"
	"io"
)

// measuredSections are those systemd-stub measures into PCR 11, in its order. The first of
// each name is the main boot entry's; the ISO's other entry, which wipes the disk, has its
// own .profile and .cmdline and is not accepted.
var measuredSections = []string{".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".uname", ".sbat", ".pcrpkey", ".profile"}

// phases are what Talos extends PCR 11 with. node-enroll runs in one of the last two.
var phases = []string{"enter-initrd", "leave-initrd", "enter-machined", "start-the-world"}

// Measure gives the PCR 11 values of a machine that runs node-enroll from this UKI
// (EFI/Linux/*.efi in the ISO), computed from the file alone.
func Measure(uki io.ReaderAt) ([][]byte, error) {
	file, err := pe.NewFile(uki)
	if err != nil {
		return nil, fmt.Errorf("reading the UKI: %w", err)
	}
	pcr := make([]byte, sha256.Size)
	measure := func(data []byte) {
		digest := sha256.Sum256(data)
		pcr = extend(sha256.New(), pcr, digest[:])
	}
	found := map[string]bool{}
	for _, name := range measuredSections {
		section := file.Section(name)
		if section == nil {
			continue
		}
		data, err := section.Data()
		if err != nil {
			return nil, fmt.Errorf("reading the UKI's %s: %w", name, err)
		}
		measure(append([]byte(name), 0))
		measure(data[:min(int(section.VirtualSize), len(data))])
		found[name] = true
	}
	for _, name := range []string{".linux", ".cmdline", ".initrd", ".pcrpkey"} {
		if !found[name] {
			return nil, fmt.Errorf("the UKI has no %s section", name)
		}
	}
	var values [][]byte
	for _, phase := range phases {
		measure([]byte(phase))
		values = append(values, pcr)
	}
	return values[2:], nil
}
