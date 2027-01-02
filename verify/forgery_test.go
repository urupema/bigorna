package verify

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/tcp"
)

// What a machine is refused or passes by when its firmware leaves PCRs alone (TPM Carte
// Blanche, CVE-2021-42299), and whatever booted extends them itself.

// otherBoot is the boot of another system on the machine of goodBoot, by a key the owner put
// in its Secure Boot.
func otherBoot() []testEvent {
	events := goodBoot([]byte("the attacker's key"))
	events[len(events)-1].data = []byte("the attacker's loader")
	return events
}

// pairing is the log an attacker writes for PCRs that differ by bank: events as shown, which
// lead to shown in SHA-256 and to measured in SHA-1.
func pairing(shown, measured []testEvent) []testEvent {
	out := slices.Clone(shown)
	for i := range out {
		out[i].sha1 = must(parseEventLog(buildLog(measured[i : i+1]))).events[0].digests[1]
	}
	return out
}

func refusedWith(t *testing.T, err error, reason Reason, detail string) {
	t.Helper()
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Reason != reason || !strings.Contains(refusal.Detail, detail) {
		t.Errorf("err = %#v", err)
	}
}

func TestAForgeryOfTheSHA256PCRsIsRefusedByTheSHA1Ones(t *testing.T) {
	genuine, real := must(parseEventLog(buildLog(goodBoot(signer)))).replay(), must(parseEventLog(buildLog(otherBoot()))).replay()
	// SHA-256 extended from its start to a genuine boot; SHA-1 as the firmware measured.
	pcrs := firmwarePCRs{genuine[0], real[1]}
	for name, test := range map[string]struct {
		log    []testEvent
		reason Reason
		detail string
	}{
		"with the log of a genuine boot":  {goodBoot(signer), UnknownImage, "PCRs the TPM quoted"},
		"with the log of its own boot":    {otherBoot(), UnknownImage, "did not sign"},
		"with each bank's digests paired": {pairing(goodBoot(signer), otherBoot()), ProofFailed, "its own data in SHA-1"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := verifier(t).Verify(context.Background(), tpm.quoting(nonce, pcrs, test.log, image, cert), nonce)
			refusedWith(t, err, test.reason, test.detail)
		})
	}
}

// Extending PCR 7 after another system booted, with what the ISO's boot would add, leaves what
// the firmware measured before it. The log's types are not measured: it can call that anything.
func TestALogThatRenamesWhatTheFirmwareMeasuredIsRefused(t *testing.T) {
	const tag = 0x6 // EV_EVENT_TAG, which says nothing of Secure Boot.
	rename := func(events []testEvent, kind, as uint32, data []byte) []testEvent {
		for i, e := range events {
			if e.pcr == 7 && e.kind == kind && bytes.Equal(e.data, data) {
				events[i].kind = as
			}
		}
		return events
	}
	off := func() []testEvent {
		events := goodBoot(signer)
		for i, e := range events {
			if e.kind == evEFIVariableDriverConfig && bytes.Equal(e.data, secureBoot(1).data) {
				events[i] = secureBoot(0)
			}
		}
		return events
	}
	theirs := authority([]byte("the attacker's key")).data
	again := slices.Concat(off(), []testEvent{secureBoot(1), {pcr: 7, kind: evSeparator, data: make([]byte, 4)}, authority(signer)})
	first := slices.IndexFunc(again, func(e testEvent) bool { return e.pcr == 7 && e.kind == evSeparator })
	again[first].kind = tag

	for name, test := range map[string]struct {
		log    []testEvent
		detail string
	}{
		"another loader's key as another event": {append(rename(otherBoot(), evEFIVariableAuthority, tag, theirs), authority(signer)), "as of type 0x6"},
		"another loader's key as a variable":    {append(rename(otherBoot(), evEFIVariableAuthority, evEFIVariableDriverConfig, theirs), authority(signer)), "after the firmware handed over"},
		"Secure Boot off as another event":      {rename(off(), evEFIVariableDriverConfig, tag, secureBoot(0).data), "as of type 0x6"},
		"Secure Boot off as a driver's key":     {rename(off(), evEFIVariableDriverConfig, evEFIVariableAuthority, secureBoot(0).data), "as what verified a driver"},
		"the separator as another event":        {again, "as of type 0x6"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := verifier(t).Verify(context.Background(), tpm.evidence(nonce, test.log, image, cert), nonce)
			refusedWith(t, err, ProofFailed, test.detail)
		})
	}
}

func TestAnActionOfTheFirmwareInPCR7Passes(t *testing.T) {
	events := slices.Insert(goodBoot(signer), 3, testEvent{pcr: 7, kind: 0x80000007, data: []byte("DMA Protection Disabled")})
	if _, err := verifier(t).Verify(context.Background(), tpm.evidence(nonce, events, image, cert), nonce); err != nil {
		t.Error(err)
	}
}

// An honest machine: the ISO booted, and the firmware logged it all the same.
func TestAFirmwareThatLeavesPCRsUnmeasuredIsRefusedByItsName(t *testing.T) {
	log := must(parseEventLog(buildLog(goodBoot(signer))))
	start, whole := log.start(), log.replay()
	onlyPCR0, allButPCR7, sha1AllButPCR4 := whole, whole, whole
	onlyPCR0[0] = start[0]
	onlyPCR0[0][0] = whole[0][0]
	allButPCR7[0][7] = start[0][7]
	sha1AllButPCR4[1][4] = start[1][4]
	for name, test := range map[string]struct {
		pcrs  firmwarePCRs
		image []byte
	}{
		"no bank measured":                     {start, image},
		"no bank, nor the image":               {start, make([]byte, 32)},
		"SHA-256 not measured":                 {firmwarePCRs{start[0], whole[1]}, image},
		"only PCR 0 of SHA-256, as a laptop":   {onlyPCR0, image},
		"only PCR 0 of SHA-256, none of SHA-1": {firmwarePCRs{onlyPCR0[0], start[1]}, image},
		"all but PCR 7 of SHA-256":             {allButPCR7, image},
		"SHA-1 not measured":                   {firmwarePCRs{whole[0], start[1]}, image},
		"all but PCR 4 of SHA-1":               {sha1AllButPCR4, image},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := verifier(t).Verify(context.Background(), tpm.quoting(nonce, test.pcrs, goodBoot(signer), test.image, cert), nonce)
			refusedWith(t, err, ProofFailed, "does not measure the whole boot")
		})
	}
}

// What Verify cannot refuse: on firmware that leaves both banks alone, another system extends
// both with the digests of a genuine log, and PCR 11 with the image's public value. If this
// test fails because the forgery is refused, the limit in Verify's comment is gone.
func TestAForgeryOnAFirmwareThatMeasuresNothingIsAKnownLimit(t *testing.T) {
	log := must(parseEventLog(buildLog(goodBoot(signer))))
	pcrs := log.start()
	for _, e := range log.events {
		if e.kind != evNoAction {
			for i, bank := range firmwareBanks {
				pcrs[i][e.pcr] = extend(bank.hash(), pcrs[i][e.pcr], e.digests[i])
			}
		}
	}
	if _, err := verifier(t).Verify(context.Background(), tpm.quoting(nonce, pcrs, goodBoot(signer), image, cert), nonce); err != nil {
		t.Errorf("the forgery is refused now: %v", err)
	}
}

// startSWTPM gives a software TPM of its own, whose PCRs are as it starts. Where the tests of
// node-enroll are given one, a missing swtpm is a failure.
func startSWTPM(t *testing.T) transport.TPM {
	t.Helper()
	program, err := exec.LookPath("swtpm")
	if err != nil {
		if os.Getenv("NODE_ENROLL_SWTPM") != "" {
			t.Fatal(err)
		}
		t.Skip("swtpm is not installed")
	}
	var addresses, ports [2]string
	for i := range addresses {
		listener := must(net.Listen("tcp", "127.0.0.1:0"))
		defer listener.Close()
		addresses[i] = listener.Addr().String()
		ports[i] = strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
		listener.Close()
	}
	var output bytes.Buffer
	command := exec.Command(program, "socket", "--tpm2", "--tpmstate", "dir="+t.TempDir(),
		"--server", "type=tcp,port="+ports[0], "--ctrl", "type=tcp,port="+ports[1], "--flags", "startup-clear")
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		command.Process.Kill()
		command.Wait()
	})
	for range 100 {
		var device *tcp.TPM
		if device, err = tcp.Open(tcp.Config{CommandAddress: addresses[0], PlatformAddress: addresses[1]}); err == nil {
			t.Cleanup(func() { device.Close() })
			return device
		}
		time.Sleep(50 * time.Millisecond)
	}
	command.Process.Kill()
	command.Wait()
	t.Fatalf("opening swtpm: %v\n%s", err, output.String())
	return nil
}

// The same with a TPM that computes and signs the quote itself: its order of the banks and its
// PCRs are what Verify has to agree with.
func TestTheQuoteOfARealTPM(t *testing.T) {
	// This TPM starts in locality 0, so the logs have no StartupLocality.
	local := func(events []testEvent) []testEvent {
		return slices.DeleteFunc(events, func(e testEvent) bool { return e.kind == evNoAction })
	}
	genuine, other := local(goodBoot(signer)), local(otherBoot())
	for name, test := range map[string]struct {
		sha256, sha1 []testEvent
		log          []testEvent
		reason       Reason
		detail       string
	}{
		"a genuine boot passes":                        {genuine, genuine, genuine, "", ""},
		"a forgery of SHA-256":                         {genuine, other, genuine, UnknownImage, "PCRs the TPM quoted"},
		"a forgery of SHA-256 with the digests paired": {genuine, other, pairing(genuine, other), ProofFailed, "its own data in SHA-1"},
		"a genuine boot that SHA-1 does not have":      {genuine, nil, genuine, ProofFailed, "does not measure the whole boot"},
		"a genuine boot that SHA-256 does not have":    {nil, genuine, genuine, ProofFailed, "does not measure the whole boot"},
	} {
		t.Run(name, func(t *testing.T) {
			device := startSWTPM(t)
			extendPCR := func(pcr uint32, alg tpm2.TPMAlgID, digest []byte) {
				t.Helper()
				if _, err := (tpm2.PCRExtend{
					PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(pcr), Auth: tpm2.PasswordAuth(nil)},
					Digests:   tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: alg, Digest: digest}}},
				}).Execute(device); err != nil {
					t.Fatal(err)
				}
			}
			for i, events := range [][]testEvent{test.sha256, test.sha1} {
				for _, e := range must(parseEventLog(buildLog(events))).events {
					extendPCR(e.pcr, quotedPCRs[i].Hash, e.digests[i])
				}
			}
			extendPCR(11, tpm2.TPMAlgSHA256, image)

			create := func(template tpm2.TPMTPublic) *tpm2.CreatePrimaryResponse {
				t.Helper()
				key, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(template)}.Execute(device)
				if err != nil {
					t.Fatal(err)
				}
				return key
			}
			template := tpm.akPublic
			template.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{})
			ek, ak := create(tpm2.RSAEKTemplate), create(template)
			quote, err := tpm2.Quote{
				SignHandle:     tpm2.AuthHandle{Handle: ak.ObjectHandle, Name: ak.Name, Auth: tpm2.PasswordAuth(nil)},
				QualifyingData: tpm2.TPM2BData{Buffer: nonce},
				InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
				PCRSelect:      tpm2.TPMLPCRSelection{PCRSelections: quotedPCRs},
			}.Execute(device)
			if err != nil {
				t.Fatal(err)
			}

			evidence := Evidence{
				EKPublic: tpm2.Marshal(ek.OutPublic), AKPublic: tpm2.Marshal(ak.OutPublic),
				Attest: quote.Quoted.Bytes(), Signature: tpm2.Marshal(quote.Signature), EventLog: buildLog(test.log),
			}
			key, _, err := readEK(evidence.EKPublic)
			if err != nil {
				t.Fatal(err)
			}
			evidence.EKCertificate = vendor.certify(key)
			v := verifier(t)
			v.Images = [][]byte{extend(firmwareBanks[0].hash(), make([]byte, 32), image)}
			_, err = v.Verify(context.Background(), evidence, nonce)
			if test.reason != "" {
				refusedWith(t, err, test.reason, test.detail)
			} else if err != nil {
				t.Error(err)
			}
		})
	}
}
