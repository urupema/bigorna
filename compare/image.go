package compare

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// An ISO has two file systems: the FAT one the firmware boots from, a partition of its own,
// and the ISO 9660 one, where Talos finds its image cache. The second has two trees of
// directories, over the same files: one for a CD and one for the first partition of a USB
// stick. All are read here, with no other program between the ISO and its comparison.
type image struct {
	boot, disc, partition map[string][]byte
}

// disk is an ISO and which of its bytes something accounts for.
type disk struct {
	data []byte
	used []bool // By sector of 512 bytes.
}

const sectorSize = 512

var errOutside = errors.New("something in it is outside it")

// read gives size bytes at offset, and accounts for them. What is left of their last sector
// must be zero, or something would be hidden there.
func (d *disk) read(offset, size int64) ([]byte, error) {
	end := (offset + size + sectorSize - 1) / sectorSize * sectorSize
	if offset < 0 || size < 0 || offset%sectorSize != 0 || end > int64(len(d.data)) {
		return nil, errOutside
	}
	if !zero(d.data[offset+size : end]) {
		return nil, fmt.Errorf("something follows the %d bytes at %d", size, offset)
	}
	for sector := offset / sectorSize; sector < end/sectorSize; sector++ {
		d.used[sector] = true
	}
	return d.data[offset : offset+size : offset+size], nil
}

func zero(data []byte) bool {
	for len(data) >= len(zeros) {
		if !bytes.Equal(data[:len(zeros)], zeros[:]) {
			return false
		}
		data = data[len(zeros):]
	}
	return bytes.Equal(data, zeros[:len(data)])
}

var zeros [4096]byte

func readImage(data []byte) (*image, error) {
	d := &disk{data: data, used: make([]bool, len(data)/sectorSize)}
	if len(data)%sectorSize != 0 {
		return nil, errors.New("its size is not of whole sectors")
	}
	mbr, err := d.read(0, sectorSize)
	if err != nil {
		return nil, err
	}
	if !zero(mbr[:446]) {
		return nil, errors.New("it has code for a BIOS to boot")
	}
	var start, size, data9660, size9660 int64
	for i := range 4 {
		entry := mbr[446+16*i:]
		from, length := int64(binary.LittleEndian.Uint32(entry[8:]))*sectorSize, int64(binary.LittleEndian.Uint32(entry[12:]))*sectorSize
		if from+length > int64(len(data)) {
			return nil, errOutside
		}
		switch kind := entry[4]; {
		case kind == 0 && length == 0:
		case kind == 0x83 && size9660 == 0:
			data9660, size9660 = from, length
		case kind == 0xef && size == 0:
			start, size = from, length
		default:
			return nil, fmt.Errorf("it has one more partition, of type %#x", kind)
		}
	}
	if size == 0 || size9660 == 0 {
		return nil, errors.New("it has not its two partitions")
	}
	out := &image{boot: map[string][]byte{}, disc: map[string][]byte{}, partition: map[string][]byte{}}
	part := func(from, size int64) *disk {
		return &disk{data: data[from : from+size], used: d.used[from/sectorSize : (from+size)/sectorSize]}
	}
	if err := part(start, size).fat(out.boot); err != nil {
		return nil, fmt.Errorf("its boot partition: %w", err)
	}
	if err := d.iso9660(start, out.disc); err != nil {
		return nil, fmt.Errorf("its ISO 9660 file system: %w", err)
	}
	if err := part(data9660, size9660).iso9660(start-data9660, out.partition); err != nil {
		return nil, fmt.Errorf("its ISO 9660 file system, as a partition: %w", err)
	}
	for sector, used := range d.used {
		if offset := sector * sectorSize; !used && !zero(data[offset:offset+sectorSize]) {
			return nil, fmt.Errorf("the bytes at %d are of no file", offset)
		}
	}
	return out, nil
}

// fat reads a FAT32 file system.
func (d *disk) fat(files map[string][]byte) error {
	if len(d.data) < sectorSize {
		return errOutside
	}
	boot := d.data[:sectorSize]
	le16, le32 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32
	reserved, fats, fatSize := int64(le16(boot[14:])), int64(boot[16]), int64(le32(boot[36:]))
	cluster := int64(boot[13]) * sectorSize
	if le16(boot[11:]) != sectorSize || le16(boot[22:]) != 0 || cluster == 0 || fats == 0 || fatSize == 0 {
		return errors.New("it is not FAT32")
	}
	if _, err := d.read(0, reserved*sectorSize); err != nil {
		return err
	}
	table, err := d.read(reserved*sectorSize, fatSize*sectorSize)
	if err != nil {
		return err
	}
	for i := int64(1); i < fats; i++ {
		other, err := d.read((reserved+i*fatSize)*sectorSize, fatSize*sectorSize)
		if err != nil {
			return err
		}
		if !bytes.Equal(other, table) {
			return errors.New("its two FATs differ")
		}
	}
	first := (reserved + fats*fatSize) * sectorSize
	// A chain read twice, a loop included, is of two files, or of none.
	seen := map[uint32]bool{}
	chain := func(at uint32, size int64) ([]byte, error) {
		var parts [][]byte
		for left := size; left != 0; {
			if seen[at] || at < 2 || int64(at)*4+4 > int64(len(table)) {
				return nil, fmt.Errorf("the chain of clusters at %d is broken", at)
			}
			seen[at] = true
			part, err := d.read(first+int64(at-2)*cluster, cluster)
			if err != nil {
				return nil, err
			}
			if left > 0 {
				if left < cluster && !zero(part[left:]) {
					return nil, fmt.Errorf("something follows the end of a file, in the cluster %d", at)
				}
				part = part[:min(left, cluster)]
				left -= int64(len(part))
			}
			parts = append(parts, part)
			at = le32(table[at*4:]) & 0x0fffffff
			if at >= 0x0ffffff8 {
				if left > 0 {
					return nil, errors.New("a file ends before its size")
				}
				return bytes.Join(parts, nil), nil
			}
		}
		if size == 0 {
			return nil, nil
		}
		return nil, errors.New("a file goes on after its size")
	}
	var directory func(prefix string, at uint32) error
	directory = func(prefix string, at uint32) error {
		entries, err := chain(at, -1)
		if err != nil {
			return err
		}
		var long []uint16
		for ; len(entries) >= 32 && entries[0] != 0; entries = entries[32:] {
			entry := entries[:32]
			if entry[0] == 0xe5 {
				return errors.New("it has a deleted file")
			}
			if entry[11] == 0x0f {
				var part []uint16
				for _, at := range []int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
					part = append(part, le16(entry[at:]))
				}
				long = append(part, long...)
				continue
			}
			if entry[11]&0x08 != 0 { // The label.
				long = nil
				continue
			}
			name := strings.TrimRight(string(entry[:8]), " ")
			if extension := strings.TrimRight(string(entry[8:11]), " "); extension != "" {
				name += "." + extension
			}
			if long != nil {
				name, _, _ = strings.Cut(string(utf16.Decode(long)), "\x00")
				long = nil
			} else if entry[12] != 0 {
				// Windows NT's: a short name in lower case.
				base, extension, dot := strings.Cut(name, ".")
				if entry[12]&0x08 != 0 {
					base = strings.ToLower(base)
				}
				if entry[12]&0x10 != 0 {
					extension = strings.ToLower(extension)
				}
				if name = base; dot {
					name += "." + extension
				}
			}
			if name == "." || name == ".." {
				continue
			}
			at := uint32(le16(entry[20:]))<<16 | uint32(le16(entry[26:]))
			if entry[11]&0x10 != 0 {
				if err := directory(prefix+name+"/", at); err != nil {
					return err
				}
				continue
			}
			content, err := chain(at, int64(le32(entry[28:])))
			if err != nil {
				return fmt.Errorf("%s: %w", prefix+name, err)
			}
			if err := add(files, prefix+name, content); err != nil {
				return err
			}
		}
		if !zero(entries) {
			return errors.New("something follows the end of a directory")
		}
		return nil
	}
	return directory("", le32(boot[44:]))
}

func add(files map[string][]byte, name string, content []byte) error {
	if _, twice := files[name]; twice {
		return fmt.Errorf("it has %s twice", name)
	}
	files[name] = content
	return nil
}

const block = 2048

// iso9660 reads the ISO 9660 file system, by its Rock Ridge names as Linux does. start is
// where the boot partition is, which must be what the firmware is sent to.
func (d *disk) iso9660(start int64, files map[string][]byte) error {
	le32 := binary.LittleEndian.Uint32
	primary := false
	var root []byte
	for at := int64(16); ; at++ {
		descriptor, err := d.read(at*block, block)
		if err != nil {
			return err
		}
		if string(descriptor[1:6]) != "CD001" {
			return errors.New("it is not ISO 9660")
		}
		if descriptor[0] == 255 {
			break
		}
		switch {
		case descriptor[0] == 1 && !primary:
			primary, root = true, descriptor[156:190]
			if int64(le32(descriptor[80:]))*block != int64(len(d.data)) {
				return errors.New("its size is not the one it says")
			}
			// The path tables: one in each byte order, which Linux does not read.
			for _, table := range []uint32{le32(descriptor[140:]), binary.BigEndian.Uint32(descriptor[148:])} {
				if _, err := d.read(int64(table)*block, int64(le32(descriptor[132:]))); err != nil {
					return err
				}
			}
		case descriptor[0] == 0 && bytes.HasPrefix(descriptor[7:], []byte("EL TORITO SPECIFICATION")):
			catalog, err := d.read(int64(le32(descriptor[71:]))*block, block)
			if err != nil {
				return err
			}
			// One entry, for UEFI, without emulation.
			if catalog[1] != 0xef || catalog[32] != 0x88 || catalog[33] != 0 || !zero(catalog[64:]) {
				return errors.New("its boot catalog is not of one UEFI image")
			}
			if int64(le32(catalog[40:]))*block != start {
				return errors.New("its boot catalog names another image than the boot partition")
			}
		default:
			return fmt.Errorf("it has a descriptor of type %d", descriptor[0])
		}
	}
	if !primary {
		return errors.New("it has no primary descriptor")
	}
	seen := map[uint32]bool{}
	var directory func(prefix string, record []byte) error
	directory = func(prefix string, record []byte) error {
		at := le32(record[2:])
		if seen[at] {
			return errors.New("a directory is in itself")
		}
		seen[at] = true
		records, err := d.read(int64(at)*block, int64(le32(record[10:])))
		if err != nil {
			return err
		}
		for offset := 0; offset < len(records); {
			length := int(records[offset])
			if length == 0 { // A record does not cross a block.
				next := min((offset/block+1)*block, len(records))
				if !zero(records[offset:next]) {
					return errors.New("something follows the end of a directory")
				}
				offset = next
				continue
			}
			if length < 34 || offset+length > len(records) {
				return errOutside
			}
			record := records[offset : offset+length]
			offset += length
			nameLength := int(record[32])
			if 33+nameLength > length {
				return errOutside
			}
			name, err := d.rockRidge(record[min(33+nameLength+(nameLength+1)%2, length):])
			if err != nil {
				return err
			}
			if nameLength == 1 && record[33] <= 1 { // Itself and its parent.
				continue
			}
			if name == "" {
				return fmt.Errorf("%s%q has no Rock Ridge name", prefix, record[33:33+nameLength])
			}
			switch record[25] {
			case 0x02:
				if err := directory(prefix+name+"/", record); err != nil {
					return err
				}
			case 0x00:
				content, err := d.read(int64(le32(record[2:]))*block, int64(le32(record[10:])))
				if err != nil {
					return fmt.Errorf("%s: %w", prefix+name, err)
				}
				if err := add(files, prefix+name, content); err != nil {
					return err
				}
			default:
				return fmt.Errorf("%s has the flags %#x", prefix+name, record[25])
			}
		}
		return nil
	}
	return directory("", root)
}

// rockRidge gives the name in the system use fields of a directory record, and refuses the
// fields that make it something else than a plain file.
func (d *disk) rockRidge(fields []byte) (string, error) {
	var name strings.Builder
	for len(fields) >= 4 && fields[0] != 0 {
		length := int(fields[2])
		if length < 4 || length > len(fields) {
			return "", errOutside
		}
		field := fields[:length]
		fields = fields[length:]
		switch kind := string(field[:2]); kind {
		case "SP", "PX", "TF", "ER", "RR":
		case "NM":
			if length < 5 || field[4] != 0 {
				return "", errors.New("a name goes on in another field")
			}
			name.Write(field[5:])
		case "CE": // More fields, elsewhere.
			if length < 28 {
				return "", errOutside
			}
			le32 := binary.LittleEndian.Uint32
			area, err := d.read(int64(le32(field[4:]))*block, block)
			if err != nil {
				return "", err
			}
			from, size := int64(le32(field[12:])), int64(le32(field[20:]))
			if from+size > block || !zero(area[:from]) || !zero(area[from+size:]) {
				return "", errors.New("something is beside the fields of a file")
			}
			more, err := d.rockRidge(area[from : from+size])
			if err != nil {
				return "", err
			}
			name.WriteString(more)
		default:
			return "", fmt.Errorf("a file has the field %q", kind)
		}
	}
	if !zero(fields) {
		return "", errors.New("something follows the fields of a file")
	}
	return name.String(), nil
}
