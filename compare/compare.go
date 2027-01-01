// Package compare checks that an official ISO is what this repository builds. Whoever checks
// it builds their own ISO from the same commit, signed with keys they make, and everything
// in the two must be equal but the signatures and the keys, which here are told apart one by
// one: those of the official ISO must be the Urupema's.
package compare

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Result is what the official ISO is, once it matches.
type Result struct {
	// PCRKey is the fingerprint of the key that signs the PCR values its disk opens to, as
	// systemd writes it: the SHA-256 of the public key.
	PCRKey string
	// Installer is the digest of the Talos it installs.
	Installer string
	// UKI is the image it boots, for verify.Measure.
	UKI []byte
}

// comparison is of an official ISO with the one of whoever checks it.
type comparison struct {
	signer      *x509.Certificate
	pcrKey      string
	differences []error
}

func (c *comparison) differ(name string, err error) {
	if err != nil {
		c.differences = append(c.differences, fmt.Errorf("%s: %w", name, err))
	}
}

// ISOs compares official, which signer must have signed, with built. The error lists all
// that differs.
func ISOs(official, built []byte, signer *x509.Certificate) (*Result, error) {
	a, err := readImage(official)
	if err != nil {
		return nil, fmt.Errorf("the official ISO: %w", err)
	}
	b, err := readImage(built)
	if err != nil {
		return nil, fmt.Errorf("the built ISO: %w", err)
	}
	c := &comparison{signer: signer}
	c.sameNames(a.boot, b.boot)
	for _, name := range shared(a.boot, b.boot) {
		c.differ(name, c.file(name, a.boot[name], b.boot[name]))
	}

	// The ISO 9660 trees: the same files again, the image cache, and the catalog that sends
	// the firmware to the boot partition, already read.
	c.sameFiles("the tree of the partition", a.partition, a.disc)
	c.sameFiles("the tree of the built partition", b.partition, b.disc)
	cacheA, restA := split(a.disc)
	cacheB, restB := split(b.disc)
	c.sameFiles("the ISO 9660 tree", restA, a.boot)
	c.sameFiles("the built ISO 9660 tree", restB, b.boot)
	installer, err := c.cache(cacheA, cacheB)
	c.differ(cachePrefix, err)
	if len(c.differences) > 0 {
		return nil, errors.Join(c.differences...)
	}

	result := &Result{PCRKey: c.pcrKey, Installer: installer}
	for name, content := range a.boot {
		if strings.HasPrefix(name, "EFI/Linux/") {
			if result.UKI != nil {
				return nil, errors.New("there are two images to boot")
			}
			result.UKI = content
		}
	}
	if result.UKI == nil || result.Installer == "" || result.PCRKey == "" {
		return nil, errors.New("both ISOs lack an image to boot or to install")
	}
	return result, nil
}

const (
	cachePrefix = "imagecache/"
	catalog     = "boot.catalog"
)

func split(files map[string][]byte) (cache, rest map[string][]byte) {
	cache, rest = map[string][]byte{}, map[string][]byte{}
	for name, content := range files {
		switch {
		case name == catalog:
		case strings.HasPrefix(name, cachePrefix):
			cache[strings.TrimPrefix(name, cachePrefix)] = content
		default:
			rest[name] = content
		}
	}
	return cache, rest
}

func shared(a, b map[string][]byte) []string {
	var names []string
	for _, name := range slices.Sorted(maps.Keys(a)) {
		if _, ok := b[name]; ok {
			names = append(names, name)
		}
	}
	return names
}

func (c *comparison) sameNames(a, b map[string][]byte) {
	for _, name := range slices.Sorted(maps.Keys(a)) {
		if _, ok := b[name]; !ok {
			c.differ(name, errors.New("only the official ISO has it"))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(b)) {
		if _, ok := a[name]; !ok {
			c.differ(name, errors.New("only the built ISO has it"))
		}
	}
}

func (c *comparison) sameFiles(what string, a, b map[string][]byte) {
	if !maps.EqualFunc(a, b, bytes.Equal) {
		c.differ(what, errors.New("it has not the same files as the rest of the ISO"))
	}
}

// file compares a file of both ISOs, or of the images they install.
func (c *comparison) file(name string, a, b []byte) error {
	switch {
	case strings.HasSuffix(strings.ToLower(name), ".efi"):
		return c.program(a, b)
	case strings.HasPrefix(name, "loader/keys/auto/") && strings.HasSuffix(name, ".auth"):
		return c.enrolled(a, b)
	case name == "EFI/keys/uki-signing-cert.der":
		if !bytes.Equal(a, c.signer.Raw) {
			return errors.New("it is not the signer's certificate")
		}
		return nil
	case !bytes.Equal(a, b):
		return errors.New("it differs")
	}
	return nil
}
