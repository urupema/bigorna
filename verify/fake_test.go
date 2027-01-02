package verify

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/google/go-tpm/tpm2"
)

// fakeTPM signs whatever a test asks, which no TPM would.
type fakeTPM struct {
	ek       *rsa.PrivateKey
	ak       *ecdsa.PrivateKey
	ekPublic tpm2.TPMTPublic
	akPublic tpm2.TPMTPublic
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func newFakeTPM() *fakeTPM {
	f := &fakeTPM{ek: must(rsa.GenerateKey(rand.Reader, 2048)), ak: must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))}
	f.ekPublic = tpm2.RSAEKTemplate
	f.ekPublic.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: f.ek.N.Bytes()})
	f.akPublic = tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, NoDA: true, Restricted: true, SignEncrypt: true},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme:  tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA, Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
			CurveID: tpm2.TPMECCNistP256,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: f.ak.X.FillBytes(make([]byte, 32))}, Y: tpm2.TPM2BECCParameter{Buffer: f.ak.Y.FillBytes(make([]byte, 32))},
		}),
	}
	return f
}

func (f *fakeTPM) sign(attest []byte) []byte {
	digest := sha256.Sum256(attest)
	r, s, err := ecdsa.Sign(rand.Reader, f.ak, digest[:])
	if err != nil {
		panic(err)
	}
	return tpm2.Marshal(tpm2.TPMTSignature{SigAlg: tpm2.TPMAlgECDSA, Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
		Hash: tpm2.TPMAlgSHA256, SignatureR: tpm2.TPM2BECCParameter{Buffer: r.Bytes()}, SignatureS: tpm2.TPM2BECCParameter{Buffer: s.Bytes()},
	})})
}

func attestOf(nonce, digest []byte, pcrs []tpm2.TPMSPCRSelection) []byte {
	return tpm2.Marshal(tpm2.TPMSAttest{
		Magic: tpm2.TPMGeneratedValue, Type: tpm2.TPMSTAttestQuote, ExtraData: tpm2.TPM2BData{Buffer: nonce},
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: pcrs},
			PCRDigest: tpm2.TPM2BDigest{Buffer: digest},
		}),
	})
}

// evidence is an honest TPM's answer for a machine whose firmware measured log and whose
// loader measured image.
func (f *fakeTPM) evidence(nonce []byte, log []testEvent, image []byte, certificate []byte) Evidence {
	return f.quoting(nonce, must(parseEventLog(buildLog(log))).replay(), log, image, certificate)
}

// quoting is the same for a TPM whose PCRs 0-7 are pcrs, whatever the log says.
func (f *fakeTPM) quoting(nonce []byte, pcrs firmwarePCRs, log []testEvent, image []byte, certificate []byte) Evidence {
	raw := buildLog(log)
	attest := attestOf(nonce, pcrs.digest(image), quotedPCRs)
	return Evidence{
		EKCertificate: certificate, EKPublic: tpm2.Marshal(tpm2.New2B(f.ekPublic)), AKPublic: tpm2.Marshal(tpm2.New2B(f.akPublic)),
		Attest: attest, Signature: f.sign(attest), EventLog: raw,
	}
}

// maker is a TPM manufacturer: a root, and an intermediate that expired long ago.
type maker struct {
	store TrustStore
	key   *ecdsa.PrivateKey
}

func newMaker() *maker {
	issue := func(name string, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
			NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0),
		}
		if parent == nil {
			parent = template
		}
		return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer))))
	}
	rootKey, key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	root := issue("Maker root", nil, rootKey, rootKey)
	intermediate := issue("Maker intermediate", root, key, rootKey)
	return &maker{store: TrustStore{Roots: []*x509.Certificate{root}, Intermediates: []*x509.Certificate{intermediate}}, key: key}
}

func (m *maker) certify(ek *rsa.PublicKey) []byte {
	template := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0)}
	return must(x509.CreateCertificate(rand.Reader, template, m.store.Intermediates[0], ek, m.key))
}

type testEvent struct {
	pcr, kind uint32
	data      []byte
	sha256    []byte // The hash of data when nil.
	sha1      []byte // The same.
}

func buildLog(events []testEvent) []byte {
	var out bytes.Buffer
	le := func(values ...any) {
		for _, value := range values {
			if err := binary.Write(&out, binary.LittleEndian, value); err != nil {
				panic(err)
			}
		}
	}
	spec := append([]byte("Spec ID Event03\x00"), 0, 0, 0, 0, 0, 2, 0, 2, 2, 0, 0, 0, 0x04, 0, 20, 0, 0x0b, 0, 32, 0, 0)
	le(uint32(0), uint32(evNoAction), make([]byte, 20), uint32(len(spec)), spec)
	for _, e := range events {
		first, second := sha1.Sum(e.data), sha256.Sum256(e.data)
		if e.sha1 != nil {
			copy(first[:], e.sha1)
		}
		if e.sha256 != nil {
			copy(second[:], e.sha256)
		}
		le(e.pcr, e.kind, uint32(2), uint16(0x04), first, uint16(0x0b), second, uint32(len(e.data)), e.data)
	}
	return out.Bytes()
}

func uefiVariable(name string, value []byte) []byte {
	units := utf16.Encode([]rune(name))
	out := make([]byte, 16, 32+2*len(units)+len(value))
	out = binary.LittleEndian.AppendUint64(out, uint64(len(units)))
	out = binary.LittleEndian.AppendUint64(out, uint64(len(value)))
	for _, unit := range units {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return append(out, value...)
}

func secureBoot(on byte) testEvent {
	return testEvent{pcr: 7, kind: evEFIVariableDriverConfig, data: uefiVariable("SecureBoot", []byte{on})}
}

func authority(certificate []byte) testEvent {
	return testEvent{pcr: 7, kind: evEFIVariableAuthority, data: uefiVariable("db", append(make([]byte, 16), certificate...))}
}

func separators() []testEvent {
	var out []testEvent
	for pcr := range uint32(8) {
		out = append(out, testEvent{pcr: pcr, kind: evSeparator, data: make([]byte, 4)})
	}
	return out
}

// goodBoot is a boot of images signed by signer, on a machine whose graphics card has a
// driver of its own that the firmware verified.
func goodBoot(signer []byte) []testEvent {
	events := []testEvent{
		{pcr: 0, kind: evNoAction, data: append([]byte("StartupLocality\x00"), 3)},
		{pcr: 0, kind: 0x8, data: []byte("firmware 1.0")},
		secureBoot(1),
		{pcr: 7, kind: evEFIVariableDriverConfig, data: uefiVariable("PK", []byte("keys"))},
		authority([]byte("the graphics card's")),
	}
	events = append(events, separators()...)
	return append(events, authority(signer), testEvent{pcr: 4, kind: evEFIBootServicesApplication, data: []byte("systemd-boot")})
}

type noFetcher struct{ t *testing.T }

func (f noFetcher) Fetch(context.Context, *rsa.PublicKey) ([]byte, error) {
	f.t.Error("the manufacturer was asked for a certificate the TPM holds")
	return nil, nil
}

type fetched struct {
	certificate []byte
	err         error
}

func (f fetched) Fetch(context.Context, *rsa.PublicKey) ([]byte, error) { return f.certificate, f.err }
