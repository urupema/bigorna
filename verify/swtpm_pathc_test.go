package verify

// End-to-end validation of path C (urupema/infra#304) against a real (software) TPM.
//
// Unlike pathc_sha1_validation_test.go, which reasons at the replay level with hand-built
// structs, this drives an actual swtpm: real EK/AK primaries, a real TPM2_Quote signed by the
// AK over one or two PCR banks, and the real verify.Verify. It shows, with genuine TPM
// cryptography:
//
//   - the #301 forgery (SHA-256 PCRs 0-7 extended from zero by software) is ACCEPTED by the
//     current SHA-256-only verifier;
//   - a SHA-1 cross-check (the cVerify prototype below) REFUSES that same forgery, because on
//     a Carte Blanche machine the firmware-measured SHA-1 bank honestly records the real boot;
//   - a genuine boot (both banks measured alike) is ACCEPTED by the SHA-1 cross-check.
//
// swtpm has no firmware, so it cannot reproduce "firmware measures SHA-1 but not SHA-256"; it
// reproduces the mechanics (two-bank quote, replay, refusal). The premise — that a given
// firmware measures SHA-1 — is the part read off the real machine. The two together cover all
// but the residual the issue notes (firmware that measures neither bank).
//
// Run via scripts: the driver starts a fresh swtpm per SCENARIO and sets SWTPM_ADDR.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // PCR bank under test; not used for security here.
	"crypto/sha256"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/tcp"
)

// akTemplateE2E mirrors node-enroll's AK: restricted ECDSA P-256 signing key.
var akTemplateE2E = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
		UserWithAuth: true, NoDA: true, Restricted: true, SignEncrypt: true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		},
		CurveID: tpm2.TPMECCNistP256,
	}),
	Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{}),
}

func openE2ESWTPM(t *testing.T) transport.TPM {
	t.Helper()
	addrs := strings.Split(os.Getenv("SWTPM_ADDR"), ",")
	if len(addrs) != 2 {
		t.Skip("SWTPM_ADDR not set (command,platform)")
	}
	tpm, err := tcp.Open(tcp.Config{CommandAddress: addrs[0], PlatformAddress: addrs[1]})
	if err != nil {
		t.Fatalf("opening swtpm: %v", err)
	}
	t.Cleanup(func() { tpm.Close() })
	return tpm
}

type e2ePrimary struct {
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
	public tpm2.TPM2BPublic
}

func e2eCreatePrimary(t *testing.T, tpm transport.TPM, tmpl tpm2.TPMTPublic) e2ePrimary {
	rsp, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(tmpl)}.Execute(tpm)
	if err != nil {
		t.Fatalf("CreatePrimary: %v", err)
	}
	return e2ePrimary{handle: rsp.ObjectHandle, name: rsp.Name, public: rsp.OutPublic}
}

// bootNoLocality is goodBoot without the StartupLocality event, so PCR 0 starts at zero like a
// freshly-started swtpm (locality 0). attacker: the attacker's own-OS boot, likewise.
func bootNoLocality(events []testEvent) []testEvent {
	out := make([]testEvent, 0, len(events))
	for _, e := range events {
		if e.kind == evNoAction {
			continue
		}
		out = append(out, e)
	}
	return out
}

// extendBank extends the swtpm's PCRs 0-7 with one bank's digest of each event's data.
func extendBank(t *testing.T, tpm transport.TPM, events []testEvent, alg tpm2.TPMAlgID) {
	t.Helper()
	for _, e := range events {
		if e.pcr >= 8 {
			continue
		}
		var digest []byte
		switch alg {
		case tpm2.TPMAlgSHA256:
			d := sha256.Sum256(e.data)
			digest = d[:]
		case tpm2.TPMAlgSHA1:
			d := sha1.Sum(e.data) //nolint:gosec // measuring the SHA-1 bank on purpose.
			digest = d[:]
		}
		if _, err := (tpm2.PCRExtend{
			PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(e.pcr), Auth: tpm2.PasswordAuth(nil)},
			Digests:   tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: alg, Digest: digest}}},
		}).Execute(tpm); err != nil {
			t.Fatalf("PCRExtend pcr %d: %v", e.pcr, err)
		}
	}
}

func readPCR(t *testing.T, tpm transport.TPM, pcr uint, alg tpm2.TPMAlgID) []byte {
	t.Helper()
	rsp, err := tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
		Hash: alg, PCRSelect: tpm2.PCClientCompatible.PCRs(pcr),
	}}}}.Execute(tpm)
	if err != nil {
		t.Fatalf("PCRRead pcr %d: %v", pcr, err)
	}
	return rsp.PCRValues.Digests[0].Buffer
}

func e2eQuote(t *testing.T, tpm transport.TPM, ak e2ePrimary, nonce []byte, sel tpm2.TPMLPCRSelection) (attest, sig []byte) {
	t.Helper()
	q, err := tpm2.Quote{
		SignHandle:     tpm2.AuthHandle{Handle: ak.handle, Name: ak.name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: nonce},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect:      sel,
	}.Execute(tpm)
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	return q.Quoted.Bytes(), tpm2.Marshal(q.Signature)
}

// cVerify is a prototype of path C: it checks the AK-signed two-bank quote over
// {sha256:0-7,11 ; sha1:0-7}. The combined PCRDigest the TPM signs is
// sha256( sha256PCR0..7 || sha256PCR11 || sha1PCR0..7 ), so the verifier recomputes it from
// the event log replayed in both banks plus the image's PCR 11 value, and requires a match.
// The honest SHA-1 quote pins PCR 4/7 to the firmware's real measurement.
func cVerify(attest, sig []byte, ak *ecdsa.PublicKey, nonce []byte, sha256PCRs [8][]byte, image []byte, log []testEvent) error {
	quoted, err := readTwoBankQuote(attest, sig, ak, nonce)
	if err != nil {
		return err
	}
	var buf []byte
	for i := range sha256PCRs {
		buf = append(buf, sha256PCRs[i]...)
	}
	buf = append(buf, image...)
	sha1PCRs := replaySHA1(log)
	for i := range sha1PCRs {
		buf = append(buf, sha1PCRs[i]...)
	}
	want := sha256.Sum256(buf)
	if !bytes.Equal(want[:], quoted) {
		return refuse(UnknownImage, "the SHA-1 bank does not match one of the Urupema's ISOs (path C)")
	}
	return nil
}

// replaySHA1 replays PCRs 0-7 in the SHA-1 bank from the event list (SHA-1 of each event's
// data), starting at zero.
func replaySHA1(events []testEvent) [8][]byte {
	var pcrs [8][]byte
	for i := range pcrs {
		pcrs[i] = make([]byte, sha1.Size)
	}
	for _, e := range events {
		if e.pcr >= 8 || e.kind == evNoAction {
			continue
		}
		d := sha1.Sum(e.data) //nolint:gosec
		h := sha1.New()       //nolint:gosec
		h.Write(pcrs[e.pcr])
		h.Write(d[:])
		pcrs[e.pcr] = h.Sum(nil)
	}
	return pcrs
}

// twoBankSelect is what a path-C node-enroll would quote: SHA-256 PCRs 0-7 and 11, then SHA-1
// PCRs 0-7. The TPM signs one digest over the PCRs in this order.
var twoBankSelect = tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
	{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7, 11)},
	{Hash: tpm2.TPMAlgSHA1, PCRSelect: tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7)},
}}

func e2eAKKey(t *testing.T, public tpm2.TPM2BPublic) *ecdsa.PublicKey {
	t.Helper()
	contents, err := public.Contents()
	if err != nil {
		t.Fatalf("AK contents: %v", err)
	}
	point, err := contents.Unique.ECC()
	if err != nil {
		t.Fatalf("AK point: %v", err)
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(point.X.Buffer), Y: new(big.Int).SetBytes(point.Y.Buffer)}
}

func e2eRSAKey(t *testing.T, public tpm2.TPM2BPublic) *rsa.PublicKey {
	t.Helper()
	contents, err := public.Contents()
	if err != nil {
		t.Fatalf("EK contents: %v", err)
	}
	unique, err := contents.Unique.RSA()
	if err != nil {
		t.Fatalf("EK unique: %v", err)
	}
	parms, err := contents.Parameters.RSADetail()
	if err != nil {
		t.Fatalf("EK parms: %v", err)
	}
	exp := int(parms.Exponent)
	if exp == 0 {
		exp = 65537
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(unique.Buffer), E: exp}
}

// readTwoBankQuote verifies the AK signature and that the quote is over twoBankSelect, then
// returns the combined PCR digest.
func readTwoBankQuote(attest, sig []byte, ak *ecdsa.PublicKey, nonce []byte) ([]byte, error) {
	signature, err := tpm2.Unmarshal[tpm2.TPMTSignature](sig)
	if err != nil {
		return nil, err
	}
	ecc, err := signature.Signature.ECDSA()
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(attest)
	if !ecdsa.Verify(ak, digest[:], new(big.Int).SetBytes(ecc.SignatureR.Buffer), new(big.Int).SetBytes(ecc.SignatureS.Buffer)) {
		return nil, refuse(ProofFailed, "two-bank quote not signed by the AK")
	}
	a, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
	if err != nil {
		return nil, err
	}
	if a.Magic != tpm2.TPMGeneratedValue || a.Type != tpm2.TPMSTAttestQuote {
		return nil, refuse(ProofFailed, "not a quote")
	}
	if !bytes.Equal(a.ExtraData.Buffer, nonce) {
		return nil, refuse(ProofFailed, "quote not for this challenge")
	}
	q, err := a.Attested.Quote()
	if err != nil {
		return nil, err
	}
	sels := q.PCRSelect.PCRSelections
	if len(sels) != 2 || sels[0].Hash != tpm2.TPMAlgSHA256 || sels[1].Hash != tpm2.TPMAlgSHA1 {
		return nil, refuse(ProofFailed, "quote is not over the SHA-256 and SHA-1 banks")
	}
	return q.PCRDigest.Buffer, nil
}

// TestSwtpmPathC runs one scenario (SCENARIO=forgery|genuine) against a fresh swtpm whose
// SHA-256 PCRs 0-7 were extended from zero to a genuine boot (the #301 forgery), and whose
// SHA-1 PCRs 0-7 hold either the attacker's real boot (forgery) or the same genuine boot.
func TestSwtpmPathC(t *testing.T) {
	scenario := os.Getenv("SCENARIO")
	if scenario == "" {
		t.Skip("SCENARIO not set")
	}
	tpm := openE2ESWTPM(t)

	good := bootNoLocality(goodBoot(signer))
	attacker := bootNoLocality(attackerBoot())

	// The honest SHA-256 PCRs 0-7 the attacker forges from zero: the genuine boot.
	extendBank(t, tpm, good, tpm2.TPMAlgSHA256)
	// PCR 11 (the image): extend with a chosen digest, then read its real value.
	img := bytes.Repeat([]byte{0x11}, 32)
	if _, err := (tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(11), Auth: tpm2.PasswordAuth(nil)},
		Digests:   tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: img}}},
	}).Execute(tpm); err != nil {
		t.Fatalf("PCRExtend 11: %v", err)
	}
	image := readPCR(t, tpm, 11, tpm2.TPMAlgSHA256)

	// The SHA-1 bank: what the firmware honestly measured.
	switch scenario {
	case "forgery":
		extendBank(t, tpm, attacker, tpm2.TPMAlgSHA1)
	case "genuine":
		extendBank(t, tpm, good, tpm2.TPMAlgSHA1)
	default:
		t.Fatalf("unknown SCENARIO %q", scenario)
	}

	ek := e2eCreatePrimary(t, tpm, tpm2.RSAEKTemplate)
	ak := e2eCreatePrimary(t, tpm, akTemplateE2E)
	nonce := bytes.Repeat([]byte{0x22}, 32)

	// Read the SHA-256 PCRs 0-7 the TPM holds (for the C digest recomputation).
	var sha256PCRs [8][]byte
	for i := uint(0); i < 8; i++ {
		sha256PCRs[i] = readPCR(t, tpm, i, tpm2.TPMAlgSHA256)
	}

	// The attacker's submitted log always claims the genuine boot (to pass checkBoot).
	submittedLog := good

	// (1) Current verifier: SHA-256-only quote + the genuine-authority log. On the forgery this
	// must PASS, reproducing the #301 hole with a real signed quote.
	sha256Sel := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7, 11)},
	}}
	attest1, sig1 := e2eQuote(t, tpm, ak, nonce, sha256Sel)
	maker := newMaker()
	ekCert := maker.certify(e2eRSAKey(t, ek.public))
	v := &Verifier{Store: maker.store, Fetcher: noFetcher{t}, Signer: signer, Images: [][]byte{image}}
	ev := Evidence{
		EKCertificate: ekCert,
		EKPublic:      tpm2.Marshal(ek.public),
		AKPublic:      tpm2.Marshal(ak.public),
		Attest:        attest1,
		Signature:     sig1,
		EventLog:      buildLog(submittedLog),
	}
	_, err := v.Verify(context.Background(), ev, nonce)
	if scenario == "forgery" && err != nil {
		t.Fatalf("current verifier should ACCEPT the forgery (the #301 hole), got: %v", err)
	}
	if scenario == "genuine" && err != nil {
		t.Fatalf("current verifier should accept the genuine boot, got: %v", err)
	}
	t.Logf("[%s] current SHA-256-only verifier: ACCEPTED (real signed quote)", scenario)

	// (2) Path C: two-bank quote + the same submitted log. The C digest is recomputed with the
	// SHA-1 replay of the submitted (genuine-authority) log.
	attest2, sig2 := e2eQuote(t, tpm, ak, nonce, twoBankSelect)
	akKey := e2eAKKey(t, ak.public)
	cErr := cVerify(attest2, sig2, akKey, nonce, sha256PCRs, image, submittedLog)
	switch scenario {
	case "forgery":
		if cErr == nil {
			t.Fatal("path C should REFUSE the forgery, but accepted it")
		}
		t.Logf("[forgery] path C: REFUSED (%v)", cErr)
	case "genuine":
		if cErr != nil {
			t.Fatalf("path C should accept the genuine boot, got: %v", cErr)
		}
		t.Log("[genuine] path C: ACCEPTED")
	}
}
