package compare

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

// The PCR key and its signatures are in what the signer signs too, so an official ISO with
// wrong ones could only come from the signer: these are checked without the ISOs.
func pcrParts(t *testing.T, key *rsa.PrivateKey, change func(map[string][]bank)) []part {
	t.Helper()
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	policy := sha256.Sum256([]byte("a policy"))
	digest := sha256.Sum256(policy[:])
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	banks := map[string][]bank{"sha256": {{[]int{11}, hex.EncodeToString(fingerprint[:]), hex.EncodeToString(policy[:]), base64.StdEncoding.EncodeToString(signature)}}}
	change(banks)
	data, err := json.Marshal(banks)
	if err != nil {
		t.Fatal(err)
	}
	return []part{{pcrKeySection, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})}, {pcrSignatureSection, data}}
}

func TestPCRSignatures(t *testing.T) {
	var keys [2]*rsa.PrivateKey
	for i := range keys {
		var err error
		if keys[i], err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			t.Fatal(err)
		}
	}
	same := func(map[string][]bank) {}
	built := pcrParts(t, keys[1], same)
	first := &comparison{}
	if err := first.pcrSignatures(pcrParts(t, keys[0], same), built); err != nil {
		t.Fatal(err)
	}
	if err := first.pcrSignatures(pcrParts(t, keys[1], same), built); err == nil || !strings.Contains(err.Error(), "another than the rest") {
		t.Errorf("two PCR keys in one ISO: %v", err)
	}
	for name, c := range map[string]struct {
		change func(map[string][]bank)
		error  string
	}{
		"another policy":     {func(b map[string][]bank) { b["sha256"][0].Policy = strings.Repeat("00", 32) }, "verification error"},
		"another key":        {func(b map[string][]bank) { b["sha256"][0].Fingerprint = "00" }, "another key"},
		"other PCRs":         {func(b map[string][]bank) { b["sha256"][0].PCRs = []int{7} }, "other PCRs"},
		"one more signature": {func(b map[string][]bank) { b["sha256"] = append(b["sha256"], b["sha256"][0]) }, "not as many"},
		"another hash":       {func(b map[string][]bank) { b["sha1"] = b["sha256"] }, "other hashes"},
	} {
		if err := (&comparison{}).pcrSignatures(pcrParts(t, keys[0], c.change), built); err == nil || !strings.Contains(err.Error(), c.error) {
			t.Errorf("%s: %v", name, err)
		}
	}
	extra := pcrParts(t, keys[0], same)
	extra[1].data = append(extra[1].data, " more"...)
	if err := (&comparison{}).pcrSignatures(extra, built); err == nil {
		t.Error("something after the signatures matched")
	}
}
