// Package main is node-enroll, which runs from the Urupema's ISO on a machine an
// organization connects, before anything is installed: it shows a code, reports the
// machine's disks, proves by the TPM that the machine booted this ISO, and only then gets
// the Talos configuration, encrypted to that TPM, and applies it.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/cosi-project/runtime/pkg/safe"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	"github.com/siderolabs/talos/pkg/machinery/client"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	"github.com/siderolabs/talos/pkg/machinery/resources/block"
	"github.com/siderolabs/talos/pkg/machinery/resources/hardware"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// Where image/node-enroll/node-enroll.yaml mounts the host's.
const (
	dev      = "/host-dev"
	eventLog = "/sys/kernel/security/tpm0/binary_bios_measurements"
)

// retryAfter leaves a refusal on the screen for long enough to be read.
const retryAfter = 30 * time.Second

func main() {
	log.SetFlags(0)
	url := os.Getenv("ENROLL_URL")
	if err := checkURL(url); err != nil {
		log.Fatal(err)
	}
	draw := show(dev)
	for {
		if err := enroll(context.Background(), url, draw); err != nil {
			draw("Não foi possível conectar: "+printable(err.Error())+".", "Nada foi instalado, e nenhum disco foi apagado.", "Um código novo aparece em instantes.")
			time.Sleep(retryAfter)
			continue
		}
		// Talos installs and reboots; ending here would start this again.
		select {}
	}
}

func enroll(ctx context.Context, url string, draw func(...string)) error {
	// machined gives an extension service on its socket the role it asks for.
	ctx = metadata.AppendToOutgoingContext(ctx, constants.APIAuthzRoleMetadataKey, "os:admin")
	talos, err := client.New(ctx, client.WithUnixSocket(constants.MachineSocketPath), client.WithGRPCDialOptions(grpc.WithTransportCredentials(insecure.NewCredentials())))
	if err != nil {
		return err
	}
	defer talos.Close()
	described, err := describe(ctx, talos)
	if err != nil {
		return err
	}
	tpm, err := linuxtpm.Open(dev + "/tpmrm0")
	if err != nil {
		return fmt.Errorf("a máquina não tem um TPM 2.0 ligado: %w", err)
	}
	defer tpm.Close()
	if err := checkPCRs(tpm); err != nil {
		return err
	}

	e := &enroller{
		url:      url,
		http:     &http.Client{Timeout: 30 * time.Second},
		interval: 3 * time.Second,
		show:     draw,
		quote: func(nonce []byte) (*QuoteResult, error) {
			events, err := os.ReadFile(eventLog)
			if err != nil {
				return nil, fmt.Errorf("reading the event log: %w", err)
			}
			return Quote(tpm, nonce, events)
		},
		activate: func(blob, secret []byte) ([]byte, error) { return Activate(tpm, blob, secret) },
		apply: func(ctx context.Context, config []byte) error {
			_, err := talos.ApplyConfiguration(ctx, &machine.ApplyConfigurationRequest{Data: config, Mode: machine.ApplyConfigurationRequest_NO_REBOOT})
			return err
		},
	}
	return e.run(ctx, described)
}

func describe(ctx context.Context, talos *client.Client) (Machine, error) {
	info, err := safe.StateGetByID[*hardware.SystemInformation](ctx, talos.COSI, hardware.SystemInformationID)
	if err != nil {
		return Machine{}, fmt.Errorf("reading the machine's identity: %w", err)
	}
	volumes, err := safe.StateListAll[*block.DiscoveredVolume](ctx, talos.COSI)
	if err != nil {
		return Machine{}, fmt.Errorf("listing the volumes: %w", err)
	}
	disks, err := safe.StateListAll[*block.Disk](ctx, talos.COSI)
	if err != nil {
		return Machine{}, fmt.Errorf("listing the disks: %w", err)
	}
	spec := info.TypedSpec()
	described := Machine{Manufacturer: spec.Manufacturer, Product: spec.ProductName, Serial: spec.SerialNumber, UUID: spec.UUID}
	iso := isoDisks(volumes.All())
	for disk := range disks.All() {
		if id := disk.Metadata().ID(); installable(id, disk.TypedSpec(), iso) {
			s := disk.TypedSpec()
			described.Disks = append(described.Disks, Disk{Path: s.DevPath, Model: s.Model, Serial: s.Serial, WWID: s.WWID, Transport: s.Transport, Size: s.Size})
		}
	}
	return described, nil
}
