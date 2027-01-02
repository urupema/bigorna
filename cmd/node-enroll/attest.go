package main

// The machine's side of the proof, the same as node-attest's: one EK and one AK for each
// TPM, whoever asks. It differs in quoting PCR 11 too, where the image is measured, and in
// returning the secret of the activation, which decrypts the configuration.

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// ekCertIndex is the NV index where the manufacturer stores the RSA 2048 EK certificate
// (TCG EK Credential Profile, section 2.2.1.4).
const ekCertIndex = tpm2.TPMHandle(0x01C00002)

// nvChunk is how much NVRead asks for at once: below every TPM's TPM_PT_NV_BUFFER_MAX.
const nvChunk = 512

// quotedPCRs are the PCRs the firmware measures the boot into (0-7) and the one the image
// is measured into (11), in the SHA-256 bank, and the firmware's again in the SHA-1 bank: some
// firmware measures only into SHA-1, and the server then still sees what booted. The server
// takes these, in this order, and no others (quotedPCRs of verify).
var quotedPCRs = tpm2.TPMLPCRSelection{
	PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7, 11)},
		{Hash: tpm2.TPMAlgSHA1, PCRSelect: tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7)},
	},
}

// bankNames are the quoted banks as the screen says them.
var bankNames = map[tpm2.TPMAlgID]string{tpm2.TPMAlgSHA256: "SHA-256", tpm2.TPMAlgSHA1: "SHA-1"}

func bankOff(bank string) error {
	return unfit{fmt.Errorf("o TPM desta máquina está sem %[1]s: ligue o %[1]s do TPM na BIOS ou atualize a BIOS", bank)}
}

func bankUnmeasured(bank string) error {
	return unfit{fmt.Errorf("a BIOS desta máquina não registra o boot inteiro em %s: atualize a BIOS ou use outra máquina", bank)}
}

// checkPCRs tells whether the TPM keeps every quoted PCR. Some firmware leaves only one bank
// on, and the TPM then quotes no PCR of the other, without an error.
func checkPCRs(tpm transport.TPM) error {
	rsp, err := tpm2.GetCapability{Capability: tpm2.TPMCapPCRs, PropertyCount: 1}.Execute(tpm)
	if err != nil {
		return fmt.Errorf("reading the TPM's PCR banks: %w", err)
	}
	banks, err := rsp.CapabilityData.Data.AssignedPCR()
	if err != nil {
		return fmt.Errorf("reading the TPM's PCR banks: %w", err)
	}
	for _, want := range quotedPCRs.PCRSelections {
		if !quotable(banks.PCRSelections, want) {
			return bankOff(bankNames[want.Hash])
		}
	}
	return nil
}

func quotable(banks []tpm2.TPMSPCRSelection, want tpm2.TPMSPCRSelection) bool {
	for _, bank := range banks {
		if bank.Hash != want.Hash || len(bank.PCRSelect) < len(want.PCRSelect) {
			continue
		}
		for i, pcrs := range want.PCRSelect {
			if bank.PCRSelect[i]&pcrs != pcrs {
				return false
			}
		}
		return true
	}
	return false
}

// checkMeasured tells whether the firmware measured the boot into every PCR of 0-7, in both
// banks. Whatever boots can extend the PCRs the firmware leaves alone to look like any boot
// (CVE-2021-42299), and the server cannot tell when it leaves both banks, so a machine that
// booted this ISO stops here.
func checkMeasured(tpm transport.TPM) error {
	for _, bank := range quotedPCRs.PCRSelections {
		if err := checkBankMeasured(tpm, bank.Hash); err != nil {
			return err
		}
	}
	return nil
}

func checkBankMeasured(tpm transport.TPM, bank tpm2.TPMAlgID) error {
	for pcr := range uint(8) {
		// One at a time: a TPM may answer fewer PCRs than it was asked for.
		rsp, err := tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
			Hash: bank, PCRSelect: tpm2.PCClientCompatible.PCRs(pcr),
		}}}}.Execute(tpm)
		if err != nil {
			return fmt.Errorf("reading the %s PCR %d: %w", bankNames[bank], pcr, err)
		}
		if len(rsp.PCRValues.Digests) != 1 {
			return fmt.Errorf("reading the %s PCR %d: the TPM answered %d values", bankNames[bank], pcr, len(rsp.PCRValues.Digests))
		}
		if !extended(rsp.PCRValues.Digests[0].Buffer) {
			return bankUnmeasured(bankNames[bank])
		}
	}
	return nil
}

// extended tells whether a PCR left the value it starts at: zeros, but for the last byte of
// PCR 0, which is the locality the TPM started in.
func extended(pcr []byte) bool {
	return len(pcr) > 0 && !bytes.Equal(pcr[:len(pcr)-1], make([]byte, len(pcr)-1))
}

// akTemplate is a restricted ECDSA P-256 signing key. Created as a primary key of the
// endorsement hierarchy, it is the same key every time on the same TPM, so the quote and
// the credential activation, run in two pods, use one key without storing it.
var akTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		NoDA:                true,
		Restricted:          true,
		SignEncrypt:         true,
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

// QuoteResult is the proof. Every field is the TPM's own encoding, except the certificate
// (DER) and the event log (the firmware's TCG2 log, as read).
type QuoteResult struct {
	EKCertificate []byte `json:"ekCertificate,omitempty"`
	EKPublic      []byte `json:"ekPublic"`
	AKPublic      []byte `json:"akPublic"`
	Attest        []byte `json:"attest"`
	Signature     []byte `json:"signature"`
	EventLog      []byte `json:"eventLog"`
}

type primary struct {
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
	public tpm2.TPM2BPublic
}

func createPrimary(tpm transport.TPM, template tpm2.TPMTPublic) (primary, error) {
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(template),
	}.Execute(tpm)
	if err != nil {
		return primary{}, err
	}
	return primary{handle: rsp.ObjectHandle, name: rsp.Name, public: rsp.OutPublic}, nil
}

func flush(tpm transport.TPM, handle tpm2.TPMHandle) {
	_, _ = tpm2.FlushContext{FlushHandle: handle}.Execute(tpm)
}

// readEKCertificate reads the manufacturer's EK certificate, or nil when the TPM holds
// none (some firmware TPMs keep it online): the server then refuses the proof.
func readEKCertificate(tpm transport.TPM) ([]byte, error) {
	pub, err := tpm2.NVReadPublic{NVIndex: ekCertIndex}.Execute(tpm)
	if err != nil {
		if errors.Is(err, tpm2.TPMRCHandle) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading the EK certificate's NV index: %w", err)
	}
	contents, err := pub.NVPublic.Contents()
	if err != nil {
		return nil, err
	}
	auth := tpm2.AuthHandle{Handle: ekCertIndex, Name: pub.NVName, Auth: tpm2.PasswordAuth(nil)}
	var cert []byte
	for offset := 0; offset < int(contents.DataSize); offset += nvChunk {
		size := min(nvChunk, int(contents.DataSize)-offset)
		rsp, err := tpm2.NVRead{AuthHandle: auth, NVIndex: tpm2.NamedHandle{Handle: ekCertIndex, Name: pub.NVName}, Size: uint16(size), Offset: uint16(offset)}.Execute(tpm)
		if err != nil {
			return nil, fmt.Errorf("reading the EK certificate: %w", err)
		}
		cert = append(cert, rsp.Data.Buffer...)
	}
	return cert, nil
}

// Quote signs the boot PCRs and the nonce with the AK, and returns them with the
// EK, its certificate and the firmware's event log.
func Quote(tpm transport.TPM, nonce []byte, eventLog []byte) (*QuoteResult, error) {
	cert, err := readEKCertificate(tpm)
	if err != nil {
		return nil, err
	}
	ek, err := createPrimary(tpm, tpm2.RSAEKTemplate)
	if err != nil {
		return nil, fmt.Errorf("creating the EK: %w", err)
	}
	defer flush(tpm, ek.handle)
	ak, err := createPrimary(tpm, akTemplate)
	if err != nil {
		return nil, fmt.Errorf("creating the AK: %w", err)
	}
	defer flush(tpm, ak.handle)
	quote, err := tpm2.Quote{
		SignHandle:     tpm2.AuthHandle{Handle: ak.handle, Name: ak.name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: nonce},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect:      quotedPCRs,
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("quoting the PCRs: %w", err)
	}
	return &QuoteResult{
		EKCertificate: cert,
		EKPublic:      tpm2.Marshal(ek.public),
		AKPublic:      tpm2.Marshal(ak.public),
		Attest:        quote.Quoted.Bytes(),
		Signature:     tpm2.Marshal(quote.Signature),
		EventLog:      eventLog,
	}, nil
}

// ekPolicy satisfies the EK's policy, PolicySecret on the endorsement hierarchy.
func ekPolicy(tpm transport.TPM, handle tpm2.TPMISHPolicy, nonceTPM tpm2.TPM2BNonce) error {
	_, err := tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: handle, NonceTPM: nonceTPM}.Execute(tpm)
	return err
}

// Activate recovers the secret sealed to this TPM's EK for the AK of the quote: only the
// TPM that signed the quote can.
func Activate(tpm transport.TPM, credentialBlob, encryptedSecret []byte) ([]byte, error) {
	ek, err := createPrimary(tpm, tpm2.RSAEKTemplate)
	if err != nil {
		return nil, fmt.Errorf("creating the EK: %w", err)
	}
	defer flush(tpm, ek.handle)
	ak, err := createPrimary(tpm, akTemplate)
	if err != nil {
		return nil, fmt.Errorf("creating the AK: %w", err)
	}
	defer flush(tpm, ak.handle)
	rsp, err := tpm2.ActivateCredential{
		ActivateHandle: tpm2.AuthHandle{Handle: ak.handle, Name: ak.name, Auth: tpm2.PasswordAuth(nil)},
		KeyHandle:      tpm2.AuthHandle{Handle: ek.handle, Name: ek.name, Auth: tpm2.Policy(tpm2.TPMAlgSHA256, 16, ekPolicy)},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: credentialBlob},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: encryptedSecret},
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("activating the credential: %w", err)
	}
	return rsp.CertInfo.Buffer, nil
}
