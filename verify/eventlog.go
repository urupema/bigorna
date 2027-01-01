package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"
)

// The firmware's TCG2 event log (TCG PC Client Platform Firmware Profile, crypto-agile
// format), little-endian: what was measured into each PCR, in order. The log itself is not
// signed: it counts only once its SHA-256 replay matches the PCRs the TPM quoted.

const (
	evNoAction                   = 0x3
	evSeparator                  = 0x4
	evEFIVariableDriverConfig    = 0x80000001
	evEFIBootServicesApplication = 0x80000003
	evEFIVariableAuthority       = 0x800000e0

	algSHA256 = 0x000b
)

type event struct {
	pcr, kind uint32
	digest    []byte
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
	if sizes[algSHA256] != sha256.Size {
		return nil, errors.New("the event log has no SHA-256 bank")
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
		if alg == algSHA256 {
			e.digest = digest
		}
	}
	if e.data, err = r.sized(); err != nil {
		return e, err
	}
	if e.digest == nil {
		return e, errors.New("an event has no SHA-256 digest")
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

func extend(pcr, digest []byte) []byte {
	h := sha256.New()
	h.Write(pcr)
	h.Write(digest)
	return h.Sum(nil)
}

// start gives the PCRs 0-7 before any event: zero, and PCR 0 the startup locality.
func (l *eventLog) start() [8][]byte {
	var pcrs [8][]byte
	for i := range pcrs {
		pcrs[i] = make([]byte, sha256.Size)
	}
	pcrs[0][sha256.Size-1] = l.locality
	return pcrs
}

// replay gives the PCRs 0-7 the log leads to: each is extended from its start by every event
// but EV_NO_ACTION.
func (l *eventLog) replay() [8][]byte {
	pcrs := l.start()
	for _, e := range l.events {
		if e.pcr < 8 && e.kind != evNoAction {
			pcrs[e.pcr] = extend(pcrs[e.pcr], e.digest)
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

func (e event) measured() error {
	digest := sha256.Sum256(e.data)
	if !bytes.Equal(digest[:], e.digest) {
		return fmt.Errorf("an event of PCR %d does not measure its own data", e.pcr)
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
		if e.pcr != 7 {
			continue
		}
		switch e.kind {
		case evSeparator:
			closed = true
		case evEFIVariableDriverConfig:
			configs++
			if closed {
				continue
			}
			name, value, err := e.variable()
			if err != nil {
				return refuse(ProofFailed, "%v", err)
			}
			if name == "SecureBoot" {
				secureBoot = bytes.Equal(value, []byte{1})
			}
		case evEFIVariableAuthority:
			if !closed {
				continue // The firmware's own drivers, before it hands over.
			}
			authorities++
			name, value, err := e.variable()
			if err != nil {
				return refuse(ProofFailed, "%v", err)
			}
			// EFI_SIGNATURE_DATA: the owner's GUID, then the certificate that verified the image.
			if name != "db" || len(value) < 16 || !bytes.Equal(value[16:], signer) {
				return refuse(UnknownImage, "an image was booted that the Urupema's key did not sign (authority from %q)", name)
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
