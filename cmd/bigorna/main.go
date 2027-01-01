// Command bigorna checks the ISO.
//
//	bigorna compare --signer <signer.pem> <official ISO> <built ISO>
//	bigorna measure <UKI>
//
// compare checks that the official ISO, signed with the certificate in signer.pem, is what
// the built one is, but for the signatures and the keys.
//
// measure prints the PCR 11 values a machine has when it runs node-enroll from a UKI
// (EFI/Linux/*.efi in the ISO), as a JSON list: what a server takes as proof of that ISO.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/urupema/bigorna/compare"
	"github.com/urupema/bigorna/verify"
)

func main() {
	if err := command(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "bigorna:", err)
		os.Exit(1)
	}
}

func command(args []string) error {
	switch {
	case len(args) == 2 && args[0] == "measure":
		file, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer file.Close()
		values, err := measure(file)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(values)
	case len(args) > 0 && args[0] == "compare":
		return compareISOs(args[1:])
	}
	return errors.New("usage: bigorna compare --signer <signer.pem> <official ISO> <built ISO> | bigorna measure <UKI>")
}

func measure(uki io.ReaderAt) ([]string, error) {
	values, err := verify.Measure(uki)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, value := range values {
		out = append(out, hex.EncodeToString(value))
	}
	return out, nil
}

func compareISOs(args []string) error {
	flags := flag.NewFlagSet("compare", flag.ExitOnError)
	signerFile := flags.String("signer", "", "the certificate the official ISO is signed with, in PEM")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *signerFile == "" || flags.NArg() != 2 {
		return errors.New("usage: bigorna compare --signer <signer.pem> <official ISO> <built ISO>")
	}
	data, err := os.ReadFile(*signerFile)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("%s holds no certificate", *signerFile)
	}
	signer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	official, err := os.ReadFile(flags.Arg(0))
	if err != nil {
		return err
	}
	built, err := os.ReadFile(flags.Arg(1))
	if err != nil {
		return err
	}
	result, err := compare.ISOs(official, built, signer)
	if err != nil {
		return fmt.Errorf("the ISOs do not match:\n%w", err)
	}
	images, err := measure(bytes.NewReader(result.UKI))
	if err != nil {
		return err
	}
	fmt.Println("The official ISO is the built one, but for the signatures and the keys.")
	fmt.Printf("ISO (SHA-256):        %x\n", sha256.Sum256(official))
	fmt.Printf("Signed by (SHA-256):  %x\n", sha256.Sum256(signer.Raw))
	fmt.Printf("PCR key (SHA-256):    %s\n", result.PCRKey)
	fmt.Printf("Installs:             %s\n", result.Installer)
	fmt.Printf("PCR 11:               %s\n", images)
	return nil
}
