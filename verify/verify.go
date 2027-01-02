// Package verify decides whether a machine that boots the Urupema's ISO is what it claims,
// from the evidence node-enroll (cmd/node-enroll) sends, and encrypts what only that machine
// may read.
package verify

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"math/big"
	"slices"

	"github.com/google/go-tpm/tpm2"
)

// Reason is why a machine is refused, in the Forja's words (NodeRefusal).
type Reason string

const (
	NoPhysicalTPM Reason = "no_physical_tpm"
	SecureBootOff Reason = "secure_boot_off"
	UnknownImage  Reason = "unknown_image"
	ProofFailed   Reason = "proof_failed"
	MachineInUse  Reason = "machine_in_use"
)

// Refusal is a proof that does not hold. Any other error says nothing of the machine.
type Refusal struct {
	Reason Reason
	Detail string
}

func (r *Refusal) Error() string { return r.Detail }

func refuse(reason Reason, format string, args ...any) error {
	return &Refusal{Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// Evidence is the machine's proof: each field is the TPM's own encoding, except the
// certificate (DER) and the event log (the firmware's, as read).
type Evidence struct {
	EKCertificate, EKPublic, AKPublic, Attest, Signature, EventLog []byte
}

// Verifier holds what a proof is checked against.
type Verifier struct {
	Store   TrustStore
	Fetcher Fetcher
	// Signer is the DER of the certificate every booted image is signed with.
	Signer []byte
	// Images are the PCR 11 values of the ISOs a machine may boot (Measure).
	Images [][]byte
}

// Machine is a TPM the evidence proved.
type Machine struct {
	fingerprint string
	ek          tpm2.LabeledEncapsulationKey
	akName      []byte
}

// TPM is the fingerprint of the EK public key, which names the TPM.
func (m *Machine) TPM() string { return m.fingerprint }

// quotedPCRs are those of node-enroll: the firmware's (0-7) in each of firmwareBanks, and the
// image's (11).
var quotedPCRs = []tpm2.TPMSPCRSelection{
	{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7, 11)},
	{Hash: tpm2.TPMAlgSHA1, PCRSelect: tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7)},
}

func readPublic(raw []byte, what string) (*tpm2.TPMTPublic, error) {
	public, err := tpm2.Unmarshal[tpm2.TPM2BPublic](raw)
	if err != nil {
		return nil, refuse(ProofFailed, "the %s could not be read: %v", what, err)
	}
	contents, err := public.Contents()
	if err != nil {
		return nil, refuse(ProofFailed, "the %s could not be read: %v", what, err)
	}
	return contents, nil
}

// readAK gives the key of a restricted signing key that never leaves its TPM: only then does
// its quote speak for the TPM.
func readAK(raw []byte) (*ecdsa.PublicKey, []byte, error) {
	ak, err := readPublic(raw, "AK")
	if err != nil {
		return nil, nil, err
	}
	a := ak.ObjectAttributes
	if !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin || !a.Restricted || !a.SignEncrypt || a.Decrypt {
		return nil, nil, refuse(ProofFailed, "the AK is not a restricted signing key bound to the TPM")
	}
	wrong := refuse(ProofFailed, "the AK is not ECDSA P-256 with SHA-256")
	if ak.Type != tpm2.TPMAlgECC || ak.NameAlg != tpm2.TPMAlgSHA256 {
		return nil, nil, wrong
	}
	parameters, err := ak.Parameters.ECCDetail()
	if err != nil || parameters.CurveID != tpm2.TPMECCNistP256 || parameters.Scheme.Scheme != tpm2.TPMAlgECDSA {
		return nil, nil, wrong
	}
	if scheme, err := parameters.Scheme.Details.ECDSA(); err != nil || scheme.HashAlg != tpm2.TPMAlgSHA256 {
		return nil, nil, wrong
	}
	point, err := ak.Unique.ECC()
	if err != nil {
		return nil, nil, wrong
	}
	name, err := tpm2.ObjectName(ak)
	if err != nil {
		return nil, nil, refuse(ProofFailed, "the AK has no name: %v", err)
	}
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(point.X.Buffer), Y: new(big.Int).SetBytes(point.Y.Buffer)}
	return key, name.Buffer, nil
}

func readEK(raw []byte) (*rsa.PublicKey, tpm2.LabeledEncapsulationKey, error) {
	ek, err := readPublic(raw, "EK")
	if err != nil {
		return nil, nil, err
	}
	// A decryption key of this TPM alone: what is sealed to it opens nowhere else.
	a := ek.ObjectAttributes
	if ek.Type != tpm2.TPMAlgRSA || !a.FixedTPM || !a.FixedParent || !a.Restricted || !a.Decrypt || a.SignEncrypt {
		return nil, nil, refuse(ProofFailed, "the EK is not a restricted RSA decryption key bound to the TPM")
	}
	parameters, err := ek.Parameters.RSADetail()
	if err != nil {
		return nil, nil, refuse(ProofFailed, "the EK could not be read: %v", err)
	}
	unique, err := ek.Unique.RSA()
	if err != nil {
		return nil, nil, refuse(ProofFailed, "the EK could not be read: %v", err)
	}
	if len(unique.Buffer) < 256 {
		return nil, nil, refuse(ProofFailed, "the EK has fewer than 2048 bits")
	}
	exponent := int(parameters.Exponent)
	if exponent == 0 {
		exponent = 65537
	}
	encapsulation, err := tpm2.ImportEncapsulationKey(ek)
	if err != nil {
		return nil, nil, refuse(ProofFailed, "the EK could not be read: %v", err)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(unique.Buffer), E: exponent}, encapsulation, nil
}

// readQuote gives the digest of the quoted PCRs, once the AK signed it over nonce.
func readQuote(e Evidence, ak *ecdsa.PublicKey, nonce []byte) ([]byte, error) {
	signature, err := tpm2.Unmarshal[tpm2.TPMTSignature](e.Signature)
	if err != nil {
		return nil, refuse(ProofFailed, "the signature could not be read: %v", err)
	}
	values, err := signature.Signature.ECDSA()
	if err != nil || values.Hash != tpm2.TPMAlgSHA256 {
		return nil, refuse(ProofFailed, "the signature is not ECDSA with SHA-256")
	}
	digest := sha256.Sum256(e.Attest)
	if !ecdsa.Verify(ak, digest[:], new(big.Int).SetBytes(values.SignatureR.Buffer), new(big.Int).SetBytes(values.SignatureS.Buffer)) {
		return nil, refuse(ProofFailed, "the quote is not signed by the AK")
	}
	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](e.Attest)
	if err != nil {
		return nil, refuse(ProofFailed, "the quote could not be read: %v", err)
	}
	if attest.Magic != tpm2.TPMGeneratedValue || attest.Type != tpm2.TPMSTAttestQuote {
		return nil, refuse(ProofFailed, "the TPM signed something that is not a quote")
	}
	if len(nonce) < 32 || !bytes.Equal(attest.ExtraData.Buffer, nonce) {
		return nil, refuse(ProofFailed, "the quote is not for this challenge")
	}
	quote, err := attest.Attested.Quote()
	if err != nil {
		return nil, refuse(ProofFailed, "the quote could not be read: %v", err)
	}
	// Both banks or nothing: whoever extends the SHA-256 PCRs by hand could turn SHA-1 off.
	if !slices.EqualFunc(quote.PCRSelect.PCRSelections, quotedPCRs, func(a, b tpm2.TPMSPCRSelection) bool {
		return a.Hash == b.Hash && bytes.Equal(a.PCRSelect, b.PCRSelect)
	}) {
		return nil, refuse(ProofFailed, "the quote is not of the SHA-256 PCRs 0-7 and 11 and the SHA-1 PCRs 0-7")
	}
	return quote.PCRDigest.Buffer, nil
}

// Verify gives the machine the evidence proves: a manufacturer's TPM, which quoted one
// Secure Boot of one of the Urupema's ISOs over nonce. That the AK lives in that TPM is
// proven by Seal: nothing else can open what it returns.
//
// It trusts the firmware to have measured the boot into the PCRs 0-7 of SHA-256 or of SHA-1.
// Some firmware leaves those of SHA-256 alone (CVE-2021-42299), and another system can extend
// them itself to what a genuine log leads to: the SHA-1 ones then still tell what booted. Where
// the firmware leaves both alone, no evidence of the TPM tells that from a genuine boot. Only
// the ISO, when it is what booted, finds such a machine (checkMeasured of cmd/node-enroll).
// The same goes for firmware that measures the boot and no Secure Boot variable, started with
// Secure Boot off (checkBoot).
func (v *Verifier) Verify(ctx context.Context, e Evidence, nonce []byte) (*Machine, error) {
	ak, akName, err := readAK(e.AKPublic)
	if err != nil {
		return nil, err
	}
	ek, encapsulation, err := readEK(e.EKPublic)
	if err != nil {
		return nil, err
	}
	quoted, err := readQuote(e, ak, nonce)
	if err != nil {
		return nil, err
	}
	log, err := parseEventLog(e.EventLog)
	if err != nil {
		return nil, refuse(ProofFailed, "%v", err)
	}
	pcrs := log.replay()
	if !v.matches(pcrs, quoted) {
		if v.unmeasured(log, pcrs, quoted) {
			return nil, refuse(ProofFailed, "the firmware does not measure the whole boot into the SHA-256 and SHA-1 PCRs 0-7: such a machine cannot prove what it booted")
		}
		// What the log shows of the boot says more to the person than the digest does.
		if err := log.checkBoot(v.Signer); err != nil {
			return nil, err
		}
		return nil, refuse(UnknownImage, "the PCRs the TPM quoted are not of one of the Urupema's ISOs")
	}
	if err := log.checkBoot(v.Signer); err != nil {
		return nil, err
	}

	certificate := e.EKCertificate
	if len(certificate) == 0 {
		if certificate, err = v.Fetcher.Fetch(ctx, ek); err != nil {
			return nil, fmt.Errorf("looking for the EK certificate: %w", err)
		}
		if len(certificate) == 0 {
			return nil, refuse(NoPhysicalTPM, "neither the TPM nor its manufacturer holds a certificate for its EK")
		}
	}
	fingerprint, err := v.Store.checkEKCertificate(certificate, ek)
	if err != nil {
		return nil, err
	}
	return &Machine{fingerprint: fingerprint, ek: encapsulation, akName: akName}, nil
}

// matches says whether the quoted digest is of these PCRs 0-7 and of one of the images.
func (v *Verifier) matches(pcrs firmwarePCRs, quoted []byte) bool {
	for _, image := range v.Images {
		if bytes.Equal(pcrs.digest(image), quoted) {
			return true
		}
	}
	return false
}

// digest is what a TPM signs when it quotes quotedPCRs, with image in PCR 11.
func (p firmwarePCRs) digest(image []byte) []byte {
	h := sha256.New()
	for _, pcr := range slices.Concat(p[0][:], [][]byte{image}, p[1][:]) {
		h.Write(pcr)
	}
	return h.Sum(nil)
}

// unmeasured says whether the quoted digest is of an honest machine whose firmware logged the
// boot and left some of the PCRs 0-7 as they start, PCR 11 too or not. The quote has only the
// digest of the PCRs, so the sets are tried: every one of a bank, with the other bank measured
// whole or not at all.
func (v *Verifier) unmeasured(log *eventLog, pcrs firmwarePCRs, quoted []byte) bool {
	const none, all = 0, 1<<8 - 1
	start := log.start()
	untouched := Verifier{Images: append(slices.Clone(v.Images), make([]byte, sha256.Size))}
	left := func(sets ...int) bool {
		partial := pcrs
		for bank, set := range sets {
			for pcr := range partial[bank] {
				if set&(1<<pcr) != 0 {
					partial[bank][pcr] = start[bank][pcr]
				}
			}
		}
		return untouched.matches(partial, quoted)
	}
	for set := 1; set <= all; set++ {
		if left(set, none) || left(none, set) || left(set, all) || left(all, set) {
			return true
		}
	}
	return false
}

// Sealed is a configuration in AES-256-GCM and its key sealed to one TPM.
type Sealed struct {
	CredentialBlob, EncryptedSecret, Nonce, Ciphertext []byte
}

// Seal encrypts the configuration so that only this machine, in this boot (id), opens it.
func (m *Machine) Seal(configuration []byte, id string) (*Sealed, error) {
	key := make([]byte, 32)
	rand.Read(key)
	blob, secret, err := tpm2.CreateCredential(rand.Reader, m.ek, m.akName, key)
	if err != nil {
		return nil, fmt.Errorf("sealing the key to the TPM: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	return &Sealed{
		CredentialBlob:  blob,
		EncryptedSecret: secret,
		Nonce:           nonce,
		Ciphertext:      gcm.Seal(nil, nonce, configuration, []byte(id)),
	}, nil
}
