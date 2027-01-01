// Command bigorna reads the ISO's images.
//
//	bigorna measure <UKI>
//
// measure prints the PCR 11 values a machine has when it runs node-enroll from a UKI
// (EFI/Linux/*.efi in the ISO), as a JSON list: what a server takes as proof of that ISO.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/urupema/bigorna/verify"
)

func main() {
	if err := command(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "bigorna:", err)
		os.Exit(1)
	}
}

func command(args []string) error {
	if len(args) != 2 || args[0] != "measure" {
		return errors.New("usage: bigorna measure <UKI>")
	}
	file, err := os.Open(args[1])
	if err != nil {
		return err
	}
	defer file.Close()
	values, err := verify.Measure(file)
	if err != nil {
		return err
	}
	var out []string
	for _, value := range values {
		out = append(out, hex.EncodeToString(value))
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
