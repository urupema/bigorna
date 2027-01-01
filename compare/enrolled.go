package compare

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
)

// enrolled compares what the ISO enrolls in a machine's Secure Boot: lists of certificates,
// which must be the same but for the signer's own. The signature over each is the
// firmware's to check, and it decides nothing else: what it signs is all compared.
func (c *comparison) enrolled(a, b []byte) error {
	mine, err := certificates(a)
	if err != nil {
		return err
	}
	theirs, err := certificates(b)
	if err != nil {
		return fmt.Errorf("the built one: %w", err)
	}
	// Talos's image builder puts the signer's first.
	if len(mine) == 0 || len(mine) != len(theirs) {
		return errors.New("it enrolls another number of certificates")
	}
	if !bytes.Equal(mine[0].data, c.signer.Raw) {
		return errors.New("it does not enroll the signer's certificate")
	}
	for i := 1; i < len(mine); i++ {
		if mine[i].owner != theirs[i].owner || !bytes.Equal(mine[i].data, theirs[i].data) {
			name := "something that is no certificate"
			if certificate, err := x509.ParseCertificate(mine[i].data); err == nil {
				name = certificate.Subject.String()
			}
			return fmt.Errorf("it enrolls another certificate: %s", name)
		}
	}
	return nil
}

type certificate struct {
	owner [16]byte
	data  []byte
}

// EFI_CERT_X509_GUID, as UEFI writes it.
var x509GUID = [16]byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}

// certificates reads a signed UEFI variable: EFI_VARIABLE_AUTHENTICATION_2, and then the
// EFI_SIGNATURE_LISTs.
func certificates(variable []byte) ([]certificate, error) {
	bad := errors.New("it is not a signed list of certificates")
	le32 := binary.LittleEndian.Uint32
	const timestamp, list, owner = 16, 28, 16
	if len(variable) < timestamp+4 {
		return nil, bad
	}
	rest := variable[timestamp:]
	length := int(le32(rest))
	if length < 24 || length > len(rest) {
		return nil, bad
	}
	var out []certificate
	for rest = rest[length:]; len(rest) > 0; {
		if len(rest) < list {
			return nil, bad
		}
		total, header, size := int(le32(rest[16:])), int(le32(rest[20:])), int(le32(rest[24:]))
		if [16]byte(rest[:16]) != x509GUID || header != 0 || size <= owner || total > len(rest) || total <= list || (total-list)%size != 0 {
			return nil, bad
		}
		for entries := rest[list:total]; len(entries) > 0; entries = entries[size:] {
			out = append(out, certificate{[16]byte(entries[:owner]), entries[owner:size]})
		}
		rest = rest[total:]
	}
	return out, nil
}
