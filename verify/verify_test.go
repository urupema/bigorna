package verify

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

var (
	tpm    = newFakeTPM()
	vendor = newMaker()
	signer = []byte("the Urupema's certificate")
	image  = bytes.Repeat([]byte{0x11}, 32)
	nonce  = bytes.Repeat([]byte{0x22}, 32)
	cert   = vendor.certify(&tpm.ek.PublicKey)
)

func verifier(t *testing.T) *Verifier {
	return &Verifier{Store: vendor.store, Fetcher: noFetcher{t}, Signer: signer, Images: [][]byte{bytes.Repeat([]byte{0x33}, 32), image}}
}

func good() Evidence { return tpm.evidence(nonce, goodBoot(signer), image, cert) }

func TestAMachineThatBootedTheISOPasses(t *testing.T) {
	machine, err := verifier(t).Verify(context.Background(), good(), nonce)
	if err != nil {
		t.Fatal(err)
	}
	if len(machine.TPM()) != 64 {
		t.Errorf("fingerprint %q", machine.TPM())
	}
	padded := good()
	padded.EKCertificate = append(slices.Clone(cert), make([]byte, 100)...)
	same, err := verifier(t).Verify(context.Background(), padded, nonce)
	if err != nil || same.TPM() != machine.TPM() {
		t.Errorf("a certificate padded in NV: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	without := func(kind uint32) []testEvent {
		return slices.DeleteFunc(goodBoot(signer), func(e testEvent) bool { return e.kind == kind })
	}
	replace := func(from, to testEvent) []testEvent {
		events := goodBoot(signer)
		for i, e := range events {
			if e.pcr == from.pcr && e.kind == from.kind && bytes.Equal(e.data, from.data) {
				events[i] = to
			}
		}
		return events
	}
	boot := func(events []testEvent) Evidence { return tpm.evidence(nonce, events, image, cert) }
	lying := authority(signer)
	lying.digest = make([]byte, 32)
	other := newFakeTPM()
	resign := func(change func(*tpm2.TPMSAttest)) Evidence {
		e := good()
		attest := must(tpm2.Unmarshal[tpm2.TPMSAttest](e.Attest))
		change(attest)
		e.Attest = tpm2.Marshal(*attest)
		e.Signature = tpm.sign(e.Attest)
		return e
	}
	edit := func(change func(*Evidence)) Evidence {
		e := good()
		change(&e)
		return e
	}
	key := func(change func(*tpm2.TPMAObject)) []byte {
		public := tpm.akPublic
		change(&public.ObjectAttributes)
		return tpm2.Marshal(tpm2.New2B(public))
	}

	for name, test := range map[string]struct {
		evidence Evidence
		reason   Reason
		detail   string
	}{
		"another image, signed by us":           {tpm.evidence(nonce, goodBoot(signer), bytes.Repeat([]byte{0x44}, 32), cert), UnknownImage, "not of one of the Urupema's ISOs"},
		"an image another key signed":           {boot(goodBoot([]byte("the Image Factory's"))), UnknownImage, "did not sign"},
		"another loader after ours":             {boot(append(goodBoot(signer), authority([]byte("a distribution's")))), UnknownImage, "did not sign"},
		"Secure Boot off":                       {boot(replace(secureBoot(1), secureBoot(0))), SecureBootOff, "Secure Boot was off"},
		"Secure Boot not measured, others were": {boot(replace(secureBoot(1), testEvent{pcr: 7, kind: evEFIVariableDriverConfig, data: uefiVariable("KEK", nil)})), SecureBootOff, "Secure Boot was off"},
		"no image verified":                     {boot(without(evEFIVariableAuthority)), SecureBootOff, "no image was verified"},
		"a VM given the TPM of its host":        {boot(append(goodBoot(signer), separators()...)), ProofFailed, "2 separators"},
		"a log without its end":                 {boot(goodBoot(signer)[:5]), ProofFailed, "0 separators"},
		"an event that measures something else": {boot(replace(authority(signer), lying)), ProofFailed, "does not measure its own data"},
		"no boot application":                   {boot(without(evEFIBootServicesApplication)), ProofFailed, "no boot application"},
		"a log that is not the TPM's":           {edit(func(e *Evidence) { e.EventLog = buildLog(append(goodBoot(signer), testEvent{pcr: 1, kind: 1})) }), UnknownImage, "PCRs the TPM quoted"},
		"a truncated log":                       {edit(func(e *Evidence) { e.EventLog = e.EventLog[:len(e.EventLog)-1] }), ProofFailed, "truncated"},
		"no log":                                {edit(func(e *Evidence) { e.EventLog = nil }), ProofFailed, "truncated"},
		"a quote for another challenge":         {tpm.evidence(bytes.Repeat([]byte{9}, 32), goodBoot(signer), image, cert), ProofFailed, "not for this challenge"},
		"a quote another key signed":            {edit(func(e *Evidence) { e.Signature = other.sign(e.Attest) }), ProofFailed, "not signed by the AK"},
		"a quote altered":                       {edit(func(e *Evidence) { e.Attest[len(e.Attest)-1] ^= 1 }), ProofFailed, "not signed by the AK"},
		"a quote a TPM did not make":            {resign(func(a *tpm2.TPMSAttest) { a.Magic = 1 }), ProofFailed, "not a quote"},
		"a quote without the image's PCR": {edit(func(e *Evidence) {
			e.Attest = attestOf(nonce, make([]byte, 32), tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7))
			e.Signature = tpm.sign(e.Attest)
		}), ProofFailed, "not of the SHA-256 PCRs"},
		"an AK that signs anything":     {edit(func(e *Evidence) { e.AKPublic = key(func(a *tpm2.TPMAObject) { a.Restricted = false }) }), ProofFailed, "not a restricted signing key"},
		"an AK that leaves its TPM":     {edit(func(e *Evidence) { e.AKPublic = key(func(a *tpm2.TPMAObject) { a.FixedTPM = false }) }), ProofFailed, "not a restricted signing key"},
		"an AK that is the EK":          {edit(func(e *Evidence) { e.AKPublic = e.EKPublic }), ProofFailed, "not a restricted signing key"},
		"an EK that is the AK":          {edit(func(e *Evidence) { e.EKPublic = e.AKPublic }), ProofFailed, "not a restricted RSA decryption key"},
		"a virtual TPM's certificate":   {edit(func(e *Evidence) { e.EKCertificate = newMaker().certify(&tpm.ek.PublicKey) }), NoPhysicalTPM, "does not chain"},
		"another TPM's certificate":     {edit(func(e *Evidence) { e.EKCertificate = vendor.certify(&other.ek.PublicKey) }), NoPhysicalTPM, "not for the key"},
		"a certificate that is not one": {edit(func(e *Evidence) { e.EKCertificate = []byte{0x30, 0x82} }), NoPhysicalTPM, "not DER"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := verifier(t).Verify(context.Background(), test.evidence, nonce)
			var refusal *Refusal
			if !errors.As(err, &refusal) || refusal.Reason != test.reason || !strings.Contains(refusal.Detail, test.detail) {
				t.Errorf("err = %#v", err)
			}
		})
	}
	if _, err := verifier(t).Verify(context.Background(), tpm.evidence(nil, goodBoot(signer), image, cert), nil); err == nil {
		t.Error("an empty challenge was answered")
	}
}

// Firmware that leaves SHA-256 PCRs alone (TPM Carte Blanche, CVE-2021-42299), and logs the
// boot all the same.
func TestAFirmwareThatLeavesPCRsUnmeasuredIsRefusedByItsName(t *testing.T) {
	log := must(parseEventLog(buildLog(goodBoot(signer))))
	onlyPCR0 := log.start()
	onlyPCR0[0] = log.replay()[0]
	allButPCR7 := log.replay()
	allButPCR7[7] = log.start()[7]
	for name, test := range map[string]struct {
		pcrs  [8][]byte
		image []byte
	}{
		"none measured":           {log.start(), image},
		"none, nor the image":     {log.start(), make([]byte, 32)},
		"only PCR 0, as a laptop": {onlyPCR0, image},
		"all but PCR 7":           {allButPCR7, image},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := verifier(t).Verify(context.Background(), tpm.quoting(nonce, test.pcrs, goodBoot(signer), test.image, cert), nonce)
			var refusal *Refusal
			if !errors.As(err, &refusal) || refusal.Reason != ProofFailed || !strings.Contains(refusal.Detail, "does not measure the whole boot") {
				t.Errorf("err = %#v", err)
			}
		})
	}
}

// What Verify cannot refuse, on the same firmware: another system extends the PCRs, left at
// their start, with the digests of a genuine log, and PCR 11 with the image's public value. If
// this test fails because the forgery is refused, the limit in Verify's comment is gone.
func TestAForgeryOnAFirmwareThatMeasuresNothingIsAKnownLimit(t *testing.T) {
	log := must(parseEventLog(buildLog(goodBoot(signer))))
	pcrs := log.start()
	for _, e := range log.events {
		if e.kind != evNoAction {
			pcrs[e.pcr] = extend(pcrs[e.pcr], e.digest)
		}
	}
	if _, err := verifier(t).Verify(context.Background(), tpm.quoting(nonce, pcrs, goodBoot(signer), image, cert), nonce); err != nil {
		t.Errorf("the forgery is refused now: %v", err)
	}
}

func TestAFirmwareThatMeasuresNoSecureBootVariablePassesOnTheImagesItVerified(t *testing.T) {
	events := slices.DeleteFunc(goodBoot(signer), func(e testEvent) bool { return e.kind == evEFIVariableDriverConfig })
	if _, err := verifier(t).Verify(context.Background(), tpm.evidence(nonce, events, image, cert), nonce); err != nil {
		t.Error(err)
	}
}

func TestACertificateTheTPMDoesNotHoldComesFromItsManufacturer(t *testing.T) {
	evidence := good()
	evidence.EKCertificate = nil
	v := verifier(t)
	v.Fetcher = fetched{certificate: cert}
	if _, err := v.Verify(context.Background(), evidence, nonce); err != nil {
		t.Error(err)
	}
	v.Fetcher = fetched{certificate: newMaker().certify(&tpm.ek.PublicKey)}
	var refusal *Refusal
	if _, err := v.Verify(context.Background(), evidence, nonce); !errors.As(err, &refusal) || refusal.Reason != NoPhysicalTPM {
		t.Errorf("the service vouched for a TPM: %v", err)
	}
	v.Fetcher = fetched{}
	if _, err := v.Verify(context.Background(), evidence, nonce); !errors.As(err, &refusal) || refusal.Reason != NoPhysicalTPM {
		t.Errorf("no certificate: %v", err)
	}
	refusal = nil
	v.Fetcher = fetched{err: errors.New("down")}
	if _, err := v.Verify(context.Background(), evidence, nonce); err == nil || errors.As(err, &refusal) {
		t.Errorf("a service that is down refused the machine: %v", err)
	}
}

type rewrite struct{ to string }

func (r rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	address := r.to + "/" + req.URL.Host + req.URL.EscapedPath()
	inner, err := http.NewRequest(req.Method, address, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultTransport.RoundTrip(inner)
}

func TestTheManufacturersServices(t *testing.T) {
	answers := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.Split(r.URL.Path, "/")[1]
		answer, ok := answers[host]
		if answer == "down" {
			w.WriteHeader(http.StatusBadGateway)
		} else if !ok {
			w.WriteHeader(http.StatusNotFound)
		}
		io.WriteString(w, answer)
	}))
	defer server.Close()
	online := Online{HTTP: &http.Client{Transport: rewrite{server.URL}}}
	fetch := func() (string, error) {
		der, err := online.Fetch(context.Background(), &rsa.PublicKey{N: tpm.ek.N, E: 65537})
		return string(der), err
	}
	if got, err := fetch(); got != "" || err != nil {
		t.Errorf("neither has it: %q %v", got, err)
	}
	answers["ekop.intel.com"] = `{"pubhash":"x","certificate":"_-8%3D"}`
	if got, err := fetch(); got != "\xff\xef" || err != nil {
		t.Errorf("Intel's: %q %v", got, err)
	}
	answers["ftpm.amd.com"] = "down"
	if got, err := fetch(); got != "\xff\xef" || err != nil {
		t.Errorf("Intel's, with AMD down: %q %v", got, err)
	}
	delete(answers, "ekop.intel.com")
	if _, err := fetch(); err == nil {
		t.Error("AMD down, and Intel has none: it may be AMD's")
	}
	answers["ftpm.amd.com"] = "der"
	if got, err := fetch(); got != "der" || err != nil {
		t.Errorf("AMD's: %q %v", got, err)
	}
}

func TestOnlyTheMachineOpensWhatIsSealedToIt(t *testing.T) {
	machine, err := verifier(t).Verify(context.Background(), good(), nonce)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := machine.Seal([]byte("the configuration"), "boot-1")
	if err != nil {
		t.Fatal(err)
	}
	// What TPM2_ActivateCredential does inside the TPM.
	seed, err := rsa.DecryptOAEP(sha256.New(), nil, tpm.ek, sealed.EncryptedSecret[len(sealed.EncryptedSecret)-256:], []byte("IDENTITY\x00"))
	if err != nil {
		t.Fatal(err)
	}
	name := must(tpm2.ObjectName(&tpm.akPublic)).Buffer
	blob := sealed.CredentialBlob
	if len(blob) > 2 && int(blob[0])<<8|int(blob[1]) == len(blob)-2 {
		blob = blob[2:]
	}
	mac, encrypted := blob[2:34], blob[34:]
	h := hmac.New(sha256.New, tpm2.KDFa(must(tpm2.TPMAlgSHA256.Hash()), seed, "INTEGRITY", nil, nil, 256))
	h.Write(encrypted)
	h.Write(name)
	if !hmac.Equal(h.Sum(nil), mac) {
		t.Fatal("the credential is not for this AK")
	}
	block := must(aes.NewCipher(tpm2.KDFa(must(tpm2.TPMAlgSHA256.Hash()), seed, "STORAGE", name, nil, 128)))
	key := make([]byte, len(encrypted))
	cipher.NewCFBDecrypter(block, make([]byte, 16)).XORKeyStream(key, encrypted) //nolint:staticcheck // The TPM's own mode.
	gcm := must(cipher.NewGCM(must(aes.NewCipher(key[2:]))))
	got, err := gcm.Open(nil, sealed.Nonce, sealed.Ciphertext, []byte("boot-1"))
	if err != nil || string(got) != "the configuration" {
		t.Errorf("%q %v", got, err)
	}
	if _, err := gcm.Open(nil, sealed.Nonce, sealed.Ciphertext, []byte("boot-2")); err == nil {
		t.Error("it opened in another boot")
	}
}

func TestTheManufacturersLoadWithoutMicrosoft(t *testing.T) {
	store := Manufacturers()
	if len(store.Roots) < 40 || len(store.Intermediates) < 250 {
		t.Errorf("%d roots, %d intermediates", len(store.Roots), len(store.Intermediates))
	}
	for _, authority := range slices.Concat(store.Roots, store.Intermediates) {
		if strings.Contains(strings.ToLower(authority.Subject.String()+authority.Issuer.String()), "microsoft") {
			t.Errorf("%s certifies virtual TPMs", authority.Subject)
		}
	}
	t.Logf("%d roots, %d intermediates", len(store.Roots), len(store.Intermediates))
}

func FuzzParseEventLog(f *testing.F) {
	f.Add(buildLog(goodBoot(signer)))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if log, err := parseEventLog(raw); err == nil {
			log.replay()
			_ = log.checkBoot(signer)
		}
	})
}

func TestDifferentCertificatesForOneEKHaveTheSameIdentity(t *testing.T) {
	maker := newMaker()
	first := maker.certify(&tpm.ek.PublicKey)
	second := maker.certify(&tpm.ek.PublicKey)
	a, err := maker.store.checkEKCertificate(first, &tpm.ek.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	b, err := maker.store.checkEKCertificate(second, &tpm.ek.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("the same EK has two identities")
	}
}
