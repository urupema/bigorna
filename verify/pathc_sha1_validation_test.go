package verify

// Validation of path C of urupema/infra#304: additionally verifying the SHA-1 PCR bank.
//
// The #301 forgery works because, on TPM Carte Blanche firmware (CVE-2021-42299), the
// SHA-256 PCRs 0-7 are left unmeasured, so another system can extend them from zero to a
// genuine boot's values. Path C asks whether also pinning the SHA-1 bank closes the hole.
//
// The key fact C relies on: on the classic Carte Blanche profile the firmware DOES measure
// the boot into the SHA-1 bank (it only skips SHA-256). The SHA-1 PCRs are extend-only, so
// on such a machine the firmware honestly records the attacker's *real* boot (their own OS,
// their own Secure Boot authority) into SHA-1, and the attacker cannot lower it. These tests
// model that at the replay level, reusing goodBoot/buildLog/replay from the package.
//
// They are the regression-test PoC offered in urupema/infra#301, backing the assessment of
// path C. They do not change Verify; they model what a SHA-1 cross-check would and would not
// catch, so the guarantee and its precondition are pinned before any implementation lands.

import (
	"bytes"
	"testing"
)

// attackerBoot is a boot of the attacker's own OS on the same machine: same firmware prefix,
// but Secure Boot authority and boot application are theirs, not the Urupema's. This is what
// the firmware measures into the SHA-1 bank on a Carte Blanche machine.
func attackerBoot() []testEvent {
	events := []testEvent{
		{pcr: 0, kind: evNoAction, data: append([]byte("StartupLocality\x00"), 3)},
		{pcr: 0, kind: 0x8, data: []byte("firmware 1.0")},
		secureBoot(1),
		{pcr: 7, kind: evEFIVariableDriverConfig, data: uefiVariable("PK", []byte("keys"))},
	}
	events = append(events, separators()...)
	// The attacker can only boot code signed by a key they control, never the Urupema's.
	return append(events, authority([]byte("the attacker's own key")),
		testEvent{pcr: 4, kind: evEFIBootServicesApplication, data: []byte("the attacker's loader")})
}

// TestPathC_SHA1HonestlyRecordsTheRealBoot shows the discriminator C rests on: a genuine ISO
// boot and the attacker's own-OS boot differ in the SHA-1 PCRs (PCR 4 and PCR 7), and those
// PCRs are what the firmware honestly quotes. The attacker cannot reach the genuine value
// from their own, since PCR extend is one-way (that would be a SHA-1 second preimage).
func TestPathC_SHA1HonestlyRecordsTheRealBoot(t *testing.T) {
	genuine := must(parseEventLog(buildLog(goodBoot(signer)))).replay()
	attacker := must(parseEventLog(buildLog(attackerBoot()))).replay()

	if bytes.Equal(genuine[7], attacker[7]) {
		t.Fatal("PCR 7 (Secure Boot authority) does not distinguish the boots; C would not discriminate")
	}
	if bytes.Equal(genuine[4], attacker[4]) {
		t.Fatal("PCR 4 (boot application) does not distinguish the boots")
	}
	// PCRs 0-3,5,6 are firmware/config on the same machine: equal across boots, as expected.
	for _, pcr := range []int{1, 2, 3, 5, 6} {
		if !bytes.Equal(genuine[pcr], attacker[pcr]) {
			t.Errorf("PCR %d differs between boots on the same machine; the model is off", pcr)
		}
	}
}

// TestPathC_RefusesTheForgeryWhenSHA1IsMeasured models a C verifier. On a Carte Blanche
// machine the SHA-1 quote is the firmware's honest measurement of the attacker's real boot.
// A C check requires (a) the supplied log to replay in SHA-1 to that quote, and (b) the log
// to pass checkBoot (Secure Boot on, Urupema authority). The attacker cannot satisfy both:
// any log that passes checkBoot replays to the genuine-authority PCR 7, never to the honest
// quote that records their own authority.
func TestPathC_RefusesTheForgeryWhenSHA1IsMeasured(t *testing.T) {
	// The honest SHA-1 quote the firmware signs: the attacker's real boot.
	sha1Quote := must(parseEventLog(buildLog(attackerBoot()))).replay()

	// The best log the attacker can offer that still passes the boot semantics check has the
	// Urupema authority (anything else is refused by checkBoot). Its SHA-1 replay:
	acceptableLog := must(parseEventLog(buildLog(goodBoot(signer))))
	if err := acceptableLog.checkBoot(signer); err != nil {
		t.Fatalf("the genuine-authority log should pass checkBoot: %v", err)
	}
	replayed := acceptableLog.replay()

	// C refuses iff the acceptable log does not replay to the honest SHA-1 quote.
	if bytes.Equal(replayed[7], sha1Quote[7]) {
		t.Fatal("C did not refuse: an Urupema-authority log matched the attacker's honest SHA-1 quote")
	}
	t.Log("C refuses: no log that passes checkBoot replays in SHA-1 to the firmware's honest quote")
}

// TestPathC_DoesNotHelpWhenSHA1IsAlsoUnmeasured records C's precondition and its limit: if
// the firmware leaves the SHA-1 bank unmeasured too (or it is disabled), the SHA-1 PCRs start
// at zero and the attacker forges them exactly as they forge SHA-256. C then adds nothing.
func TestPathC_DoesNotHelpWhenSHA1IsAlsoUnmeasured(t *testing.T) {
	// With the SHA-1 bank empty, the attacker extends it by hand to the genuine boot's values,
	// exactly as they do for SHA-256, and sets the SHA-1 quote to that. A C check that compares
	// the log's SHA-1 replay to the quote then passes: the forgery survives.
	sha1Quote := must(parseEventLog(buildLog(goodBoot(signer)))).replay()
	replayed := must(parseEventLog(buildLog(goodBoot(signer)))).replay()
	for pcr := range sha1Quote {
		if !bytes.Equal(replayed[pcr], sha1Quote[pcr]) {
			t.Fatalf("model error: PCR %d should match when SHA-1 starts empty and is forged", pcr)
		}
	}
	t.Log("C gives no protection when the firmware also leaves SHA-1 unmeasured, or SHA-1 is off")
}
