package verify

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"unicode/utf16"
)

// The firmware's TCG2 event log (TCG PC Client Platform Firmware Profile, crypto-agile
// format), little-endian: what was measured into each PCR, in order. The log itself is not
// signed: it counts only once its replay in every bank matches the PCRs the TPM quoted.
// Even then only the digests are proven. An event's type is not measured, and its data only
// when the digest is the data's own hash.

const (
	evNoAction                   = 0x3
	evSeparator                  = 0x4
	evEFIVariableDriverConfig    = 0x80000001
	evEFIBootServicesApplication = 0x80000003
	evEFIVariableAuthority       = 0x800000e0
)

// firmwareBanks are the PCR banks the firmware has to measure the boot into, in the order of
// quotedPCRs. SHA-1 is only a second witness, never enough alone: some firmware measures the
// boot into it and leaves the SHA-256 PCRs for whatever boots to extend. To pass there, a
// boot of something else would have to reach in SHA-1 the PCRs of a genuine one, a second
// preimage, which is not what SHA-1 is broken for (collisions).
var firmwareBanks = [...]struct {
	alg  uint16
	name string
	size uint32
	hash func() hash.Hash
}{
	{0x000b, "SHA-256", sha256.Size, sha256.New},
	{0x0004, "SHA-1", sha1.Size, sha1.New},
}

// firmwarePCRs are the PCRs 0-7 of each of firmwareBanks.
type firmwarePCRs [len(firmwareBanks)][8][]byte

type event struct {
	pcr, kind uint32
	digests   [len(firmwareBanks)][]byte
	data      []byte
}

type eventLog struct {
	events []event
	// locality is the one the TPM started in: PCR 0 starts at it.
	locality byte
}

var errTruncated = errors.New("the event log is truncated")

type reader struct{ rest []byte }

func (r *reader) bytes(n uint32) ([]byte, error) {
	if uint64(n) > uint64(len(r.rest)) {
		return nil, errTruncated
	}
	out := r.rest[:n]
	r.rest = r.rest[n:]
	return out, nil
}

func (r *reader) u16() (uint16, error) {
	b, err := r.bytes(2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

func (r *reader) u32() (uint32, error) {
	b, err := r.bytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *reader) sized() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	return r.bytes(n)
}

// banks reads the first event, in the SHA-1 format, which declares each bank's digest size.
func banks(r *reader) (map[uint16]uint32, error) {
	if _, err := r.u32(); err != nil {
		return nil, err
	}
	kind, err := r.u32()
	if err != nil {
		return nil, err
	}
	if kind != evNoAction {
		return nil, errors.New("the event log does not start with its Spec ID event")
	}
	if _, err := r.bytes(20); err != nil {
		return nil, err
	}
	data, err := r.sized()
	if err != nil {
		return nil, err
	}
	spec := &reader{data}
	signature, err := spec.bytes(16)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(signature, []byte("Spec ID Event03\x00")) {
		return nil, errors.New("the event log is not in the crypto-agile format")
	}
	if _, err := spec.bytes(8); err != nil { // platformClass, version, errata, uintnSize
		return nil, err
	}
	count, err := spec.u32()
	if err != nil {
		return nil, err
	}
	sizes := map[uint16]uint32{}
	for range count {
		alg, err := spec.u16()
		if err != nil {
			return nil, err
		}
		size, err := spec.u16()
		if err != nil {
			return nil, err
		}
		sizes[alg] = uint32(size)
	}
	for _, bank := range firmwareBanks {
		if sizes[bank.alg] != bank.size {
			return nil, fmt.Errorf("the event log has no %s bank", bank.name)
		}
	}
	return sizes, nil
}

func parseEvent(r *reader, sizes map[uint16]uint32) (event, error) {
	var e event
	var err error
	if e.pcr, err = r.u32(); err != nil {
		return e, err
	}
	if e.kind, err = r.u32(); err != nil {
		return e, err
	}
	count, err := r.u32()
	if err != nil {
		return e, err
	}
	for range count {
		alg, err := r.u16()
		if err != nil {
			return e, err
		}
		size, declared := sizes[alg]
		if !declared {
			return e, fmt.Errorf("the event log uses a bank it did not declare (%#x)", alg)
		}
		digest, err := r.bytes(size)
		if err != nil {
			return e, err
		}
		for i, bank := range firmwareBanks {
			if alg == bank.alg {
				e.digests[i] = digest
			}
		}
	}
	if e.data, err = r.sized(); err != nil {
		return e, err
	}
	for i, bank := range firmwareBanks {
		if e.digests[i] == nil {
			return e, fmt.Errorf("an event has no %s digest", bank.name)
		}
	}
	return e, nil
}

func parseEventLog(raw []byte) (*eventLog, error) {
	r := &reader{raw}
	sizes, err := banks(r)
	if err != nil {
		return nil, err
	}
	log := &eventLog{}
	for len(r.rest) > 0 {
		e, err := parseEvent(r, sizes)
		if err != nil {
			return nil, err
		}
		if e.kind == evNoAction && e.pcr == 0 && len(e.data) > 16 && bytes.Equal(e.data[:16], []byte("StartupLocality\x00")) {
			log.locality = e.data[16]
		}
		log.events = append(log.events, e)
	}
	return log, nil
}

func extend(h hash.Hash, pcr, digest []byte) []byte {
	h.Write(pcr)
	h.Write(digest)
	return h.Sum(nil)
}

// start gives the PCRs 0-7 before any event: zero, and PCR 0 the startup locality.
func (l *eventLog) start() firmwarePCRs {
	var pcrs firmwarePCRs
	for i, bank := range firmwareBanks {
		for pcr := range pcrs[i] {
			pcrs[i][pcr] = make([]byte, bank.size)
		}
		pcrs[i][0][bank.size-1] = l.locality
	}
	return pcrs
}

// replay gives the PCRs 0-7 the log leads to: each is extended from its start by every event
// but EV_NO_ACTION.
func (l *eventLog) replay() firmwarePCRs {
	pcrs := l.start()
	for _, e := range l.events {
		if e.pcr < 8 && e.kind != evNoAction {
			for i, bank := range firmwareBanks {
				pcrs[i][e.pcr] = extend(bank.hash(), pcrs[i][e.pcr], e.digests[i])
			}
		}
	}
	return pcrs
}

// variable reads a UEFI_VARIABLE_DATA, only of an event whose digest is the hash of its own
// data: any other could say one thing and measure another.
func (e event) variable() (name string, value []byte, err error) {
	if err := e.measured(); err != nil {
		return "", nil, err
	}
	if len(e.data) < 32 {
		return "", nil, errors.New("a UEFI variable in the event log is truncated")
	}
	nameLength, dataLength := binary.LittleEndian.Uint64(e.data[16:]), binary.LittleEndian.Uint64(e.data[24:])
	rest := e.data[32:]
	if nameLength > uint64(len(rest))/2 || dataLength > uint64(len(rest))-nameLength*2 {
		return "", nil, errors.New("a UEFI variable in the event log is truncated")
	}
	units := make([]uint16, nameLength)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(rest[2*i:])
	}
	return string(utf16.Decode(units)), rest[nameLength*2 : nameLength*2+dataLength], nil
}

// measured tells whether the event's digest is the hash of its data, in every bank: a log
// could otherwise pair the digest of one boot in SHA-256 with that of another in SHA-1.
func (e event) measured() error {
	for i, bank := range firmwareBanks {
		h := bank.hash()
		h.Write(e.data)
		if !bytes.Equal(h.Sum(nil), e.digests[i]) {
			return fmt.Errorf("an event of PCR %d does not measure its own data in %s", e.pcr, bank.name)
		}
	}
	return nil
}

// checkBoot refuses a log that is not one boot of images signed by signer with Secure Boot
// on: PCRs 0-7 each closed by one normal separator (a second one is a second boot on the
// same TPM, such as a VM passed this TPM by its host), Secure Boot enabled, and every image
// verified after the separator, the boot loaders, signed by signer alone.
//
// Some firmware measures no Secure Boot variable into PCR 7, against the PC Client profile,
// yet logs the images Secure Boot verified. Only when PCR 7 holds no variable at all, those
// verifications stand for it being on, since firmware verifies nothing with it off.
//
// An event's type is the log's word alone, and a system that booted something else can extend
// PCR 7 further and call what the firmware had measured there by another type. So every event
// of PCR 7 has to measure its own data, and that data has to be what its type holds.
func (l *eventLog) checkBoot(signer []byte) error {
	for pcr := range uint32(8) {
		var separators []event
		for _, e := range l.events {
			if e.pcr == pcr && e.kind == evSeparator {
				separators = append(separators, e)
			}
		}
		if len(separators) != 1 {
			return refuse(ProofFailed, "PCR %d has %d separators: the log is not one boot of this machine", pcr, len(separators))
		}
		if err := separators[0].measured(); err != nil {
			return refuse(ProofFailed, "%v", err)
		}
		if !bytes.Equal(separators[0].data, make([]byte, 4)) {
			return refuse(ProofFailed, "the firmware reported an error in PCR %d", pcr)
		}
	}

	var configs, authorities int
	secureBoot, closed := false, false
	for _, e := range l.events {
		if e.pcr != 7 || e.kind == evNoAction {
			continue
		}
		if err := e.measured(); err != nil {
			return refuse(ProofFailed, "%v", err)
		}
		name, value, err := e.variable()
		switch e.kind {
		case evSeparator:
			closed = true
		case evEFIVariableDriverConfig:
			if err != nil {
				return refuse(ProofFailed, "%v", err)
			}
			if closed {
				return refuse(ProofFailed, "the log has the Secure Boot variable %q after the firmware handed over", name)
			}
			configs++
			if name == "SecureBoot" {
				secureBoot = bytes.Equal(value, []byte{1})
			}
		case evEFIVariableAuthority:
			if err != nil {
				return refuse(ProofFailed, "%v", err)
			}
			if !closed { // The firmware's own drivers, before it hands over.
				if name != "db" {
					return refuse(ProofFailed, "the log has the variable %q as what verified a driver", name)
				}
				continue
			}
			authorities++
			// EFI_SIGNATURE_DATA: the owner's GUID, then the certificate that verified the image.
			if name != "db" || len(value) < 16 || !bytes.Equal(value[16:], signer) {
				return refuse(UnknownImage, "an image was booted that the Urupema's key did not sign (authority from %q)", name)
			}
		default:
			if err == nil || bytes.Equal(e.data, make([]byte, 4)) {
				return refuse(ProofFailed, "the log has a Secure Boot event of PCR 7 as of type %#x", e.kind)
			}
		}
	}
	if configs > 0 && !secureBoot {
		return refuse(SecureBootOff, "Secure Boot was off")
	}
	if authorities == 0 {
		return refuse(SecureBootOff, "no image was verified by Secure Boot after the firmware")
	}
	for _, e := range l.events {
		if e.pcr == 4 && e.kind == evEFIBootServicesApplication {
			return nil
		}
	}
	return refuse(ProofFailed, "the log shows no boot application")
}
