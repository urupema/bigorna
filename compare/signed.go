package compare

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/foxboron/go-uefi/authenticode"
)

// program compares two EFI programs: all but the signature of each, and, of a UKI, the key
// its PCR values are signed with and those signatures.
func (c *comparison) program(a, b []byte) error {
	bodyA, partsA, err := unsigned(a)
	if err != nil {
		return err
	}
	bodyB, partsB, err := unsigned(b)
	if err != nil {
		return fmt.Errorf("the built one: %w", err)
	}
	if !bytes.Equal(bodyA, bodyB) {
		return errors.New("it differs in more than its signatures")
	}
	program, err := authenticode.Parse(bytes.NewReader(a))
	if err != nil {
		return err
	}
	if ok, err := program.Verify(c.signer); err != nil || !ok {
		return errors.Join(errors.New("the signer did not sign it"), err)
	}
	if len(partsA) == 0 && len(partsB) == 0 {
		return nil
	}
	return c.pcrSignatures(partsA, partsB)
}

// part is a section of a UKI that depends on the PCR key.
type part struct {
	name string
	data []byte
}

const (
	pcrKeySection       = ".pcrpkey"
	pcrSignatureSection = ".pcrsig"
)

// unsigned gives an EFI program without its signature, and its parts that depend on the PCR
// key, which it leaves as zeros.
func unsigned(program []byte) ([]byte, []part, error) {
	bad := errors.New("it is not an EFI program this reads")
	le16, le32 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32
	if len(program) < 0x40 || string(program[:2]) != "MZ" {
		return nil, nil, bad
	}
	pe := int(le32(program[0x3c:]))
	const optional, directories, securityEntry = 24, 112, 4
	entry := pe + optional + directories + 8*securityEntry
	if pe < 0 || entry+8 > len(program) || string(program[pe:pe+4]) != "PE\x00\x00" || le16(program[pe+optional:]) != 0x20b {
		return nil, nil, bad
	}
	// The signature is one, and the file ends with it.
	at, size := int(le32(program[entry:])), int(le32(program[entry+4:]))
	if size < 8 || at < entry || at+size != len(program) {
		return nil, nil, errors.New("its signature is not at its end")
	}
	length := int(le32(program[at:]))
	if length < 8 || length > size || size-length >= 8 || !zero(program[at+length:]) {
		return nil, nil, errors.New("something is beside its signature")
	}
	body := bytes.Clone(program[:at])
	clear(body[entry : entry+8])

	var parts []part
	sections := pe + optional + int(le16(program[pe+20:]))
	for i := range int(le16(program[pe+6:])) {
		header := sections + 40*i
		if header+40 > at {
			return nil, nil, bad
		}
		name := string(bytes.TrimRight(program[header:header+8], "\x00"))
		if name != pcrKeySection && name != pcrSignatureSection {
			continue
		}
		used, raw, from := int(le32(program[header+8:])), int(le32(program[header+16:])), int(le32(program[header+20:]))
		if used > raw || from < header || from+raw > at {
			return nil, nil, bad
		}
		// What follows it in the section stays in the body, to be compared.
		parts = append(parts, part{name, program[from : from+used]})
		clear(body[from : from+used])
	}
	return body, parts, nil
}

// bank is how systemd writes the signed values of PCR 11, by hash.
type bank struct {
	PCRs        []int  `json:"pcrs"`
	Fingerprint string `json:"pkfp"`
	Policy      string `json:"pol"`
	Signature   string `json:"sig"`
}

// pcrSignatures checks that the PCR key of a UKI is one, the same in the whole ISO, that it
// made each of the signatures, and that there are as many, of the same PCRs, in both.
func (c *comparison) pcrSignatures(a, b []part) error {
	if len(a) != len(b) {
		return errors.New("its PCR signatures are not as many")
	}
	var key *rsa.PublicKey
	var fingerprint string
	for i, part := range a {
		if part.name != b[i].name {
			return errors.New("its PCR signatures are in another order")
		}
		if part.name != pcrKeySection {
			continue
		}
		if key != nil {
			return errors.New("it has two PCR keys")
		}
		block, rest := pem.Decode(part.data)
		if block == nil || len(bytes.TrimSpace(rest)) > 0 || len(block.Headers) > 0 || !bytes.HasPrefix(part.data, []byte("-----BEGIN")) {
			return errors.New("its PCR key is not one key")
		}
		public, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("its PCR key: %w", err)
		}
		ok := false
		if key, ok = public.(*rsa.PublicKey); !ok {
			return errors.New("its PCR key is not RSA")
		}
		sum := sha256.Sum256(x509.MarshalPKCS1PublicKey(key))
		fingerprint = hex.EncodeToString(sum[:])
	}
	if key == nil {
		return errors.New("it has no PCR key")
	}
	if c.pcrKey != "" && c.pcrKey != fingerprint {
		return errors.New("its PCR key is another than the rest of the ISO's")
	}
	c.pcrKey = fingerprint
	for i, part := range a {
		if part.name != pcrSignatureSection {
			continue
		}
		mine, err := readBanks(part.data)
		if err != nil {
			return fmt.Errorf("its PCR signatures: %w", err)
		}
		theirs, err := readBanks(b[i].data)
		if err != nil {
			return fmt.Errorf("the built one's PCR signatures: %w", err)
		}
		if len(mine) != len(theirs) {
			return errors.New("its PCR signatures are of other hashes")
		}
		for hash, signatures := range mine {
			if len(signatures) != len(theirs[hash]) {
				return fmt.Errorf("its PCR signatures of %s are not as many", hash)
			}
			for j, signature := range signatures {
				if fmt.Sprint(signature.PCRs) != fmt.Sprint(theirs[hash][j].PCRs) {
					return fmt.Errorf("its PCR signatures of %s are of other PCRs", hash)
				}
				if err := signature.verify(key, fingerprint, hash); err != nil {
					return fmt.Errorf("its PCR signatures of %s: %w", hash, err)
				}
			}
		}
	}
	return nil
}

func readBanks(data []byte) (map[string][]bank, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var banks map[string][]bank
	if err := decoder.Decode(&banks); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("something follows them")
	}
	return banks, nil
}

var hashes = map[string]crypto.Hash{"sha256": crypto.SHA256, "sha384": crypto.SHA384, "sha512": crypto.SHA512}

func (s bank) verify(key *rsa.PublicKey, fingerprint, name string) error {
	hash, ok := hashes[name]
	if !ok {
		return errors.New("the hash is unknown")
	}
	policy, err := hex.DecodeString(s.Policy)
	if err != nil {
		return err
	}
	if s.Fingerprint != fingerprint {
		return errors.New("one is of another key")
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(s.Signature)
	if err != nil {
		return err
	}
	digest := hash.New()
	digest.Write(policy)
	return rsa.VerifyPKCS1v15(key, hash, digest.Sum(nil), signature)
}
