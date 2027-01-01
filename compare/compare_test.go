package compare

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"os"
	"strings"
	"testing"
)

// isos are an official ISO, its signer's certificate, and another built of the same commit
// with other keys: BIGORNA_ISOS=<official ISO>,<signer.pem>,<built ISO>, which the CI sets.
func isos(t *testing.T) (official, built []byte, signer *x509.Certificate) {
	t.Helper()
	paths := strings.Split(os.Getenv("BIGORNA_ISOS"), ",")
	if len(paths) != 3 {
		t.Skip("BIGORNA_ISOS is not set")
	}
	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	block, _ := pem.Decode(read(paths[1]))
	signer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return read(paths[0]), read(paths[2]), signer
}

func TestAnISOOfAnotherKeyMatches(t *testing.T) {
	official, built, signer := isos(t)
	if _, err := ISOs(official, built, signer); err != nil {
		t.Fatal(err)
	}
}

func TestAnAlteredISODoesNotMatch(t *testing.T) {
	official, built, signer := isos(t)
	files, err := readImage(official)
	if err != nil {
		t.Fatal(err)
	}
	// where gives the offset of the content of a file, in one of its trees.
	where := func(content []byte) int {
		at := bytes.Index(official, content[:min(len(content), 4096)])
		if at < 0 {
			t.Fatal("the file is in no one place")
		}
		return at
	}
	find := func(prefix string, files map[string][]byte) []byte {
		for name, content := range files {
			if strings.HasPrefix(name, prefix) {
				return content
			}
		}
		t.Fatalf("no %s", prefix)
		return nil
	}
	// The boot partition comes last, so the first copy of a file is that of ISO 9660.
	partition := int(binary.LittleEndian.Uint32(official[446+16+8:])) * sectorSize
	booted := func(content []byte) int {
		return partition + bytes.Index(official[partition:], content[:min(len(content), 4096)])
	}
	uki := find("EFI/Linux/", files.boot)
	db := find("loader/keys/auto/db.auth", files.boot)
	var layer []byte
	for name, content := range files.disc {
		if strings.HasPrefix(name, cachePrefix+blobs) && len(content) > len(layer) {
			layer = content
		}
	}
	empty := bytes.LastIndex(official, make([]byte, 2*sectorSize))

	for name, c := range map[string]struct {
		at    int
		error string
	}{
		"the image the firmware boots":             {booted(uki) + len(uki)/2, "differs in more than its signatures"},
		"the same image in the other tree":         {where(uki) + len(uki)/2, "not the same files"},
		"the signature of the image":               {booted(uki) + len(uki) - 300, "did not sign it"},
		"the PCR key of the image":                 {booted(uki) + bytes.Index(uki, []byte("-----BEGIN PUBLIC KEY")) + 100, "EFI/Linux/"},
		"a PCR signature of the image":             {booted(uki) + bytes.Index(uki, []byte(`"sig":"`)) + 20, "did not sign it"},
		"the loader":                               {booted(find("EFI/BOOT/", files.boot)) + 5000, "EFI/BOOT/BOOTX64.EFI"},
		"a certificate the machine enrolls":        {booted(db) + len(db) - 50, "enrolls another certificate"},
		"the settings of the loader":               {booted(find("loader/loader.conf", files.boot)), "loader/loader.conf"},
		"the Talos it installs":                    {where(layer) + len(layer)/2, "not of its one image"},
		"bytes of no file":                         {empty + sectorSize, "of no file"},
		"code for a BIOS":                          {0, "a BIOS"},
		"where the firmware is sent to":            {int(binary.LittleEndian.Uint32(official[17*block+71:]))*block + 40, "boot"},
		"the second tree, of a USB stick":          {32768 + 16*block + 158, ""},
		"a name in the directories of the ISO":     {bytes.Index(official, []byte("loader")), "the same files"},
		"a name in the directories of a USB stick": {bytes.LastIndex(official[:partition], []byte("random-seed")), "the same files"},
	} {
		t.Run(name, func(t *testing.T) {
			official[c.at] ^= 1
			defer func() { official[c.at] ^= 1 }()
			_, err := ISOs(official, built, signer)
			if err == nil {
				t.Fatal("it matched")
			}
			if !strings.Contains(err.Error(), c.error) {
				t.Errorf("another error than %q: %v", c.error, err)
			}
		})
	}

	t.Run("signed by another", func(t *testing.T) {
		if _, err := ISOs(built, official, signer); err == nil || !strings.Contains(err.Error(), "did not sign it") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("cut short", func(t *testing.T) {
		if _, err := ISOs(official[:len(official)-sectorSize], built, signer); err == nil {
			t.Error("it matched")
		}
	})
}
