package verify

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// The TPM manufacturers' certificate authorities, from Microsoft's list of trusted TPM CAs,
// without Microsoft's own, which also certifies virtual TPMs.
var (
	//go:embed ek-roots.pem
	rootsPEM []byte
	//go:embed ek-intermediates.pem
	intermediatesPEM []byte
)

// TrustStore is who may vouch for a TPM.
type TrustStore struct{ Roots, Intermediates []*x509.Certificate }

// parsePEM leaves out what crypto/x509 cannot read: a TPM such an authority issued cannot
// be checked, and is refused.
func parsePEM(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, cert)
		}
	}
	return out
}

// Manufacturers is the trust store of physical TPMs.
func Manufacturers() TrustStore {
	return TrustStore{Roots: parsePEM(rootsPEM), Intermediates: parsePEM(intermediatesPEM)}
}

// trimDER keeps only the DER SEQUENCE: an NV index is often larger than the certificate it
// holds.
func trimDER(der []byte) ([]byte, error) {
	bad := errors.New("the EK certificate is not DER")
	if len(der) < 2 || der[0] != 0x30 {
		return nil, bad
	}
	length, header := int(der[1]), 2
	if length >= 0x80 {
		n := length & 0x7f
		if n < 1 || n > 3 || len(der) < 2+n {
			return nil, bad
		}
		length, header = 0, 2+n
		for _, b := range der[2 : 2+n] {
			length = length<<8 | int(b)
		}
	}
	if header+length > len(der) {
		return nil, bad
	}
	return der[:header+length], nil
}

// integerOf is the DER INTEGER of an RSA modulus.
func integerOf(modulus []byte) []byte {
	value := modulus
	if value[0]&0x80 != 0 {
		value = append([]byte{0}, value...)
	}
	return append([]byte{0x02, 0x82, byte(len(value) >> 8), byte(len(value))}, value...)
}

// checkEKCertificate gives the public key's fingerprint once it is the EK's (the modulus
// the TPM holds is the one it certifies) and chains to a manufacturer's root. Validity dates
// are not checked: a TPM's identity does not expire, and manufacturers issued intermediates
// that already have. The key is matched in the signed bytes, not parsed: some EK
// certificates name it with the RSAES-OAEP algorithm, which parsers do not read.
func (s TrustStore) checkEKCertificate(raw []byte, ek *rsa.PublicKey) (fingerprint string, err error) {
	der, err := trimDER(raw)
	if err != nil {
		return "", refuse(NoPhysicalTPM, "%v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", refuse(NoPhysicalTPM, "the EK certificate could not be read: %v", err)
	}
	if !bytes.Contains(cert.RawTBSCertificate, integerOf(ek.N.Bytes())) {
		return "", refuse(NoPhysicalTPM, "the EK certificate is not for the key the TPM holds")
	}
	// By name and signature: what proves the chain is the signature.
	issuerOf := func(child *x509.Certificate, among []*x509.Certificate) *x509.Certificate {
		for _, issuer := range among {
			if issuer.Subject.String() == child.Issuer.String() &&
				issuer.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil {
				return issuer
			}
		}
		return nil
	}
	current := cert
	for range 6 {
		if issuerOf(current, s.Roots) != nil {
			digest := sha256.Sum256(x509.MarshalPKCS1PublicKey(ek))
			return hex.EncodeToString(digest[:]), nil
		}
		next := issuerOf(current, s.Intermediates)
		if next == nil || !next.IsCA {
			break
		}
		current = next
	}
	return "", refuse(NoPhysicalTPM, "the EK certificate (issued by %s) does not chain to a TPM manufacturer", cert.Issuer)
}

// Fetcher finds the EK certificate of a TPM that holds none: firmware TPMs keep it at the
// processor's manufacturer. It is only how the certificate arrives: it is checked exactly as
// one read from the TPM, so a service cannot vouch for a TPM, only fail to answer.
type Fetcher interface {
	// Fetch answers nil when the manufacturers hold none.
	Fetch(ctx context.Context, ek *rsa.PublicKey) ([]byte, error)
}

// Online asks AMD (fTPM) and Intel (PTT).
type Online struct{ HTTP *http.Client }

const (
	amdService   = "https://ftpm.amd.com/pki/aia/"
	intelService = "https://ekop.intel.com/ekcertservice/"
	maxAnswer    = 64 << 10
)

// amdURL names the EK by the first 16 bytes of sha256(00 00 22 22 || exponent || modulus).
func amdURL(ek *rsa.PublicKey) string {
	h := sha256.New()
	h.Write([]byte{0, 0, 0x22, 0x22})
	_ = binary.Write(h, binary.BigEndian, uint32(ek.E))
	h.Write(ek.N.Bytes())
	return amdService + hex.EncodeToString(h.Sum(nil)[:16])
}

// intelURL names the EK by the base64url of sha256(modulus || exponent), as tpm2-tools'
// tpm2_getekcertificate does.
func intelURL(ek *rsa.PublicKey) string {
	h := sha256.New()
	h.Write(ek.N.Bytes())
	h.Write([]byte{byte(ek.E >> 16), byte(ek.E >> 8), byte(ek.E)})
	return intelService + url.QueryEscape(base64.URLEncoding.EncodeToString(h.Sum(nil)))
}

func (o Online) get(ctx context.Context, address string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	rsp, err := o.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer rsp.Body.Close()
	switch {
	case rsp.StatusCode == http.StatusNotFound, rsp.StatusCode == http.StatusBadRequest:
		return nil, nil
	case rsp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s answered %d", req.URL.Host, rsp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(rsp.Body, maxAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxAnswer {
		return nil, fmt.Errorf("%s answered more than a certificate", req.URL.Host)
	}
	return body, nil
}

// Fetch asks both, since an EK without a certificate does not say whose it is.
func (o Online) Fetch(ctx context.Context, ek *rsa.PublicKey) ([]byte, error) {
	amd, amdErr := o.get(ctx, amdURL(ek))
	if len(amd) > 0 {
		if block, _ := pem.Decode(amd); block != nil {
			return block.Bytes, nil
		}
		return amd, nil
	}
	intel, intelErr := o.get(ctx, intelURL(ek))
	if len(intel) > 0 {
		return intelCertificate(intel)
	}
	// One that did not answer may hold it: that is no refusal.
	return nil, errors.Join(amdErr, intelErr)
}

// intelCertificate reads Intel's answer: JSON with the DER in base64url, percent-encoded.
func intelCertificate(body []byte) ([]byte, error) {
	var answer struct {
		Certificate string `json:"certificate"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, fmt.Errorf("reading Intel's EK certificate: %w", err)
	}
	encoded, err := url.PathUnescape(answer.Certificate)
	if err != nil {
		return nil, fmt.Errorf("reading Intel's EK certificate: %w", err)
	}
	der, err := base64.URLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("reading Intel's EK certificate: %w", err)
	}
	return der, nil
}
