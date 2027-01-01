package link

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"

	"github.com/siderolabs/crypto/x509"
	securityapi "github.com/siderolabs/talos/pkg/machinery/api/security"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Trust gives each machine the certificate its Talos API serves with, as trustd does on
// Talos's own control planes. A machine whose Talos API has none never finishes booting, and
// Talos restarts it.
type Trust struct {
	securityapi.UnimplementedSecurityServiceServer
	// CA signs the certificates; Token is the organization's, in every machine's configuration.
	CA    *x509.PEMEncodedCertificateAndKey
	Token string
}

// Certificate signs a server certificate, and never one a client could use.
func (t *Trust) Certificate(ctx context.Context, in *securityapi.CertificateRequest) (*securityapi.CertificateResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	token := md.Get("token")
	if t.Token == "" || len(token) != 1 || subtle.ConstantTimeCompare([]byte(token[0]), []byte(t.Token)) != 1 {
		return nil, status.Error(codes.Unauthenticated, "not a machine of this organization")
	}
	block, _ := pem.Decode(in.GetCsr())
	if block == nil {
		return nil, status.Error(codes.InvalidArgument, "no certificate request")
	}
	signed, err := x509.NewCertificateFromCSRBytes(t.CA.Crt, t.CA.Key, in.GetCsr(),
		x509.KeyUsage(stdx509.KeyUsageDigitalSignature),
		x509.ExtKeyUsage([]stdx509.ExtKeyUsage{stdx509.ExtKeyUsageServerAuth}),
		x509.OverrideSubject(func(subject *pkix.Name) { subject.Organization = nil }),
	)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "signing the certificate request: %v", err)
	}
	return &securityapi.CertificateResponse{Ca: t.CA.Crt, Crt: signed.X509CertificatePEM}, nil
}

// Serve answers on listener with a certificate of its own for Address.
func (t *Trust) Serve(ctx context.Context, listener net.Listener) error {
	ca, err := x509.NewCertificateAuthorityFromCertificateAndKey(t.CA)
	if err != nil {
		return err
	}
	pair, err := x509.NewKeyPair(ca,
		x509.IPAddresses([]net.IP{net.ParseIP(Address)}),
		x509.CommonName("trust"),
		x509.NotAfter(ca.Crt.NotAfter),
		x509.KeyUsage(stdx509.KeyUsageDigitalSignature),
		x509.ExtKeyUsage([]stdx509.ExtKeyUsage{stdx509.ExtKeyUsageServerAuth}),
	)
	if err != nil {
		return err
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{*pair.Certificate}, MinVersion: tls.VersionTLS13})))
	securityapi.RegisterSecurityServiceServer(server, t)
	context.AfterFunc(ctx, server.Stop)
	return server.Serve(listener)
}
