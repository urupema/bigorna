// Package machine is the Talos configuration a machine gets once it proved itself: what runs
// on it, and what the network it is on may reach.
package machine

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/template"

	"github.com/urupema/bigorna/link"
)

//go:embed machine.yaml
var machineYAML string

var machineTemplate = template.Must(template.New("machine").Funcs(template.FuncMap{
	// A JSON string is a YAML one, whatever is in it: a person may write the node's name, and
	// the machine its disk's serial number.
	"json": func(value string) (string, error) {
		data, err := json.Marshal(value)
		return string(data), err
	},
}).Parse(machineYAML))

// Disk is the one the person picked, the only one that is wiped.
type Disk struct {
	Serial, WWID string
	// Size is in bytes; 0 when unknown.
	Size int64
}

// Machine is what the configuration of one machine takes. It has no private key: those of
// the cluster never leave it.
type Machine struct {
	// Name is the node's in its cluster.
	Name string
	Disk Disk
	// MachineToken and MachinesCA, in PEM, are of Talos's API, the same for every machine of
	// the cluster, and ClusterCA, in PEM, is of Kubernetes's.
	MachineToken          string
	MachinesCA, ClusterCA []byte
	// BootstrapToken makes it a node, and LinkToken links it.
	BootstrapToken, LinkToken string
	// LinkURL is where its organization's link is.
	LinkURL string
	// Installer and Kubelet are images.
	Installer, Kubelet string
	// Pods and Services are the cluster's networks.
	Pods, Services string
}

// Configuration is the Talos configuration of the machine.
func (m Machine) Configuration() ([]byte, error) {
	disk, err := selector(m.Disk)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = machineTemplate.Execute(&out, map[string]string{
		"MachineToken": m.MachineToken, "MachinesCA": base64.StdEncoding.EncodeToString(m.MachinesCA),
		"BootstrapToken": m.BootstrapToken, "ClusterCA": string(m.ClusterCA),
		"Installer": m.Installer, "Kubelet": m.Kubelet, "Disk": disk,
		"LinkPrefix": link.Address + "/32", "NotLink": "!" + link.Address + "/32",
		"LinkURL": "LINK_URL=" + m.LinkURL, "LinkToken": "LINK_TOKEN=" + m.LinkToken,
		"Name": m.Name, "Endpoint": "https://" + link.Address + ":6443",
		"Pods": m.Pods, "Services": m.Services,
	})
	return out.Bytes(), err
}

// selector finds the disk the person picked by everything the machine said of it: a disk of
// another machine, or two that answer to one serial number, is none.
func selector(disk Disk) (string, error) {
	var conditions []string
	add := func(field, value string) {
		if value != "" {
			conditions = append(conditions, fmt.Sprintf("%s == %s", field, celString(value)))
		}
	}
	add("disk.serial", disk.Serial)
	add("disk.wwid", disk.WWID)
	if len(conditions) == 0 {
		return "", errors.New("the disk has neither a serial number nor a WWID")
	}
	if disk.Size > 0 {
		conditions = append(conditions, fmt.Sprintf("disk.size == %du", disk.Size))
	}
	return strings.Join(conditions, " && "), nil
}

// celString quotes every byte that is not plain, so that nothing a machine reports is read
// as an expression.
func celString(value string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range value {
		switch {
		case r == '"' || r == '\\':
			out.WriteByte('\\')
			out.WriteRune(r)
		case r < 0x20 || r > 0x7e:
			fmt.Fprintf(&out, `\U%08x`, r)
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
	return out.String()
}
