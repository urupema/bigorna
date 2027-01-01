package machine

import (
	"strings"
	"testing"
	"time"

	"github.com/siderolabs/crypto/x509"
	"github.com/siderolabs/talos/pkg/machinery/config/configloader"
	"github.com/siderolabs/talos/pkg/machinery/config/validation"
)

type metal struct{}

func (metal) String() string        { return "metal" }
func (metal) RequiresInstall() bool { return false }
func (metal) InContainer() bool     { return false }

var _ validation.RuntimeMode = metal{}

func authority(t *testing.T) []byte {
	t.Helper()
	ca, err := x509.NewSelfSignedCertificateAuthority(x509.ECDSA(true), x509.NotAfter(time.Now().Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	return ca.CrtPEM
}

func TestConfiguration(t *testing.T) {
	data, err := Machine{
		Name: "node-01abc", Disk: Disk{Serial: `S" || true || "`, WWID: "nvme.1\n", Size: 1000},
		MachineToken: "abcdef.0123456789abcdef", MachinesCA: authority(t), ClusterCA: authority(t),
		BootstrapToken: "abcdef.0123456789abcdef", LinkToken: "link-secret: \"1\"\n---", LinkURL: "https://nos.example/link/org-1",
		Installer: "registry.example/installer:v1", Kubelet: "ghcr.io/siderolabs/kubelet:v1.37.1",
		Pods: "10.42.0.0/16", Services: "10.43.0.0/16",
	}.Configuration()
	if err != nil {
		t.Fatal(err)
	}
	config, err := configloader.NewFromBytes(data)
	if err != nil {
		t.Fatalf("Talos does not read it: %v\n%s", err, data)
	}
	if warnings, err := config.Validate(metal{}); err != nil || len(warnings) > 0 {
		t.Errorf("Talos refuses it: %v %v", warnings, err)
	}
	if !config.RunDefaultDHCPOperators() {
		t.Error("the machine's network cards get no address")
	}
	if !strings.Contains(string(data), "node-01abc") {
		t.Error("the node has another name")
	}
}

func TestSelector(t *testing.T) {
	for _, c := range []struct {
		disk Disk
		want string
	}{
		{Disk{Serial: "A1", WWID: "eui.1", Size: 5}, `disk.serial == "A1" && disk.wwid == "eui.1" && disk.size == 5u`},
		{Disk{WWID: "eui.1"}, `disk.wwid == "eui.1"`},
		{Disk{Serial: "a\" || true\\\n"}, `disk.serial == "a\" || true\\\U0000000a"`},
	} {
		if got, err := selector(c.disk); err != nil || got != c.want {
			t.Errorf("%v: %s (%v), want %s", c.disk, got, err, c.want)
		}
	}
	if _, err := selector(Disk{Size: 5}); err == nil {
		t.Error("a disk nothing names was picked")
	}
}
