package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/tcp"
)

// openSWTPM connects to an swtpm listening as NODE_ENROLL_SWTPM=<command addr>,<platform addr>
// (swtpm socket --tpm2 --server type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags startup-clear).
// Without it, the tests that need a TPM are skipped.
func openSWTPM(t *testing.T) transport.TPM {
	t.Helper()
	addrs := strings.Split(os.Getenv("NODE_ENROLL_SWTPM"), ",")
	if len(addrs) != 2 {
		t.Skip("NODE_ENROLL_SWTPM is not set")
	}
	tpm, err := tcp.Open(tcp.Config{CommandAddress: addrs[0], PlatformAddress: addrs[1]})
	if err != nil {
		t.Fatalf("opening swtpm: %v", err)
	}
	t.Cleanup(func() { tpm.Close() })
	return tpm
}

func TestABankIsQuotableOnlyWithEveryPCROfTheProof(t *testing.T) {
	bank := func(hash tpm2.TPMAlgID, pcrs ...byte) tpm2.TPMSPCRSelection {
		return tpm2.TPMSPCRSelection{Hash: hash, PCRSelect: pcrs}
	}
	sha256, sha1 := bank(tpm2.TPMAlgSHA256, 0xff, 0xff, 0xff), bank(tpm2.TPMAlgSHA1, 0xff, 0xff, 0xff)
	for name, test := range map[string]struct {
		banks              []tpm2.TPMSPCRSelection
		hasSHA256, hasSHA1 bool
	}{
		"both banks":          {[]tpm2.TPMSPCRSelection{sha1, sha256}, true, true},
		"SHA-256 is empty":    {[]tpm2.TPMSPCRSelection{sha1, bank(tpm2.TPMAlgSHA256, 0, 0, 0)}, false, true},
		"SHA-1 is empty":      {[]tpm2.TPMSPCRSelection{bank(tpm2.TPMAlgSHA1, 0, 0, 0), sha256}, true, false},
		"only SHA-1":          {[]tpm2.TPMSPCRSelection{sha1}, false, true},
		"only SHA-256":        {[]tpm2.TPMSPCRSelection{sha256}, true, false},
		"no SHA-256 PCR 11":   {[]tpm2.TPMSPCRSelection{sha1, bank(tpm2.TPMAlgSHA256, 0xff, 0xf7, 0xff)}, false, true},
		"no SHA-1 PCR 7":      {[]tpm2.TPMSPCRSelection{bank(tpm2.TPMAlgSHA1, 0x7f, 0xff, 0xff), sha256}, true, false},
		"only PCRs 0-7 SHA-1": {[]tpm2.TPMSPCRSelection{bank(tpm2.TPMAlgSHA1, 0xff, 0, 0), sha256}, true, true},
	} {
		if got := quotable(test.banks, quotedPCRs.PCRSelections[0]); got != test.hasSHA256 {
			t.Errorf("%s: SHA-256 %v", name, got)
		}
		if got := quotable(test.banks, quotedPCRs.PCRSelections[1]); got != test.hasSHA1 {
			t.Errorf("%s: SHA-1 %v", name, got)
		}
	}
}

func TestATPMWithBothBanksPasses(t *testing.T) {
	if err := checkPCRs(openSWTPM(t)); err != nil {
		t.Fatal(err)
	}
}

func TestAPCRThatLeftItsStartIsExtended(t *testing.T) {
	zeros, locality, measured := make([]byte, 32), make([]byte, 32), make([]byte, 32)
	locality[31] = 3
	measured[0] = 1
	for name, test := range map[string]struct {
		pcr  []byte
		want bool
	}{"zeros": {zeros, false}, "the startup locality": {locality, false}, "nothing": {nil, false}, "measured": {measured, true}} {
		if got := extended(test.pcr); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The software TPM has no firmware, so its PCRs 0-7 start as such a machine leaves them.
func TestAFirmwareThatLeavesAPCRUnmeasuredIsToldSo(t *testing.T) {
	tpm := openSWTPM(t)
	for _, bank := range []struct {
		hash tpm2.TPMAlgID
		name string
		size int
	}{{tpm2.TPMAlgSHA256, "em SHA-256", 32}, {tpm2.TPMAlgSHA1, "em SHA-1", 20}} {
		for pcr := range tpm2.TPMHandle(8) {
			if err := checkMeasured(tpm); !errors.As(err, &unfit{}) || !strings.Contains(err.Error(), bank.name) {
				t.Fatalf("with PCRs %d-7 unmeasured %s: %v", pcr, bank.name, err)
			}
			if _, err := (tpm2.PCRExtend{
				PCRHandle: tpm2.AuthHandle{Handle: pcr, Auth: tpm2.PasswordAuth(nil)},
				Digests:   tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: bank.hash, Digest: bytes.Repeat([]byte{1}, bank.size)}}},
			}).Execute(tpm); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := checkMeasured(tpm); err != nil {
		t.Errorf("with all measured: %v", err)
	}
}

func TestTheProofQuotesTheImageAndOpensWhatIsSealedToItsTPM(t *testing.T) {
	tpm := openSWTPM(t)
	quote, err := Quote(tpm, []byte("nonce"), []byte("log"))
	if err != nil {
		t.Fatal(err)
	}
	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](quote.Attest)
	if err != nil {
		t.Fatal(err)
	}
	info, err := attest.Attested.Quote()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(attest.ExtraData.Buffer, []byte("nonce")) || !bytes.Equal(tpm2.Marshal(info.PCRSelect), tpm2.Marshal(quotedPCRs)) {
		t.Errorf("quoted %+v", info.PCRSelect)
	}

	ekPublic, _ := tpm2.Unmarshal[tpm2.TPM2BPublic](quote.EKPublic)
	ek, _ := ekPublic.Contents()
	akPublic, _ := tpm2.Unmarshal[tpm2.TPM2BPublic](quote.AKPublic)
	ak, _ := akPublic.Contents()
	name, err := tpm2.ObjectName(ak)
	if err != nil {
		t.Fatal(err)
	}
	encapsulation, err := tpm2.ImportEncapsulationKey(ek)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	blob, secret, err := tpm2.CreateCredential(rand.Reader, encapsulation, name.Buffer, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Activate(tpm, blob, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, key) {
		t.Error("the TPM recovered another key")
	}

	name.Buffer[len(name.Buffer)-1] ^= 1
	blob, secret, err = tpm2.CreateCredential(rand.Reader, encapsulation, name.Buffer, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(tpm, blob, secret); err == nil {
		t.Error("it opened what was sealed for another key")
	}
}
