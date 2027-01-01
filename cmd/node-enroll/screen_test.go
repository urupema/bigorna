package main

import (
	"errors"
	"strings"
	"testing"
)

func arts(t *testing.T) (small, large *art) {
	t.Helper()
	small, err := readArt(8, 16, smallText, smallCode, smallLogo)
	if err != nil {
		t.Fatal(err)
	}
	if large, err = readArt(16, 32, largeText, largeCode, largeLogo); err != nil {
		t.Fatal(err)
	}
	return small, large
}

func screens(code string) map[string]screen {
	machine := Machine{Serial: "S-1"}
	for range 4 {
		machine.Disks = append(machine.Disks, Disk{Model: "A disk with quite a long name", WWID: "eui.00000000000000000000000000000001", Size: 1e12})
	}
	return map[string]screen{
		"code":    codeScreen(machine, code, "https://forja.institutourupema.com.br"),
		"proving": provingScreen(machine),
		"failure": failureScreen(errors.New("o servidor recusou")),
		"unfit":   failureScreen(unfit{errors.New("o TPM desta máquina está sem SHA-256: ligue o SHA-256 do TPM na BIOS ou atualize a BIOS")}),
		"defect":  failureScreen(unfit{errors.New("a BIOS desta máquina não registra o boot inteiro em SHA-256: atualize a BIOS ou use outra máquina")}),
	}
}

func TestScreensFitTheConsole(t *testing.T) {
	small, large := arts(t)
	for _, size := range []struct {
		art        *art
		cols, rows int
	}{{large, 120, 33}, {large, 240, 67}, {small, 128, 48}, {small, 160, 50}, {small, 170, 48}, {small, 100, 37}} {
		for name, s := range screens("WQMK-3R8G") {
			c := newCanvas(size.art, size.cols, size.rows)
			c.draw(s, "https://forja.institutourupema.com.br")
			if len(c.glyphs) > maxGlyphs {
				t.Errorf("%s takes %d glyphs in %dx%d", name, len(c.glyphs), size.cols, size.rows)
			}
			// The record comes last, where nothing else is drawn over it.
			written := c.String()
			if want := glyphsOf(c, s.record); !strings.Contains(written, want) {
				t.Errorf("%s ends without its record in %dx%d", name, size.cols, size.rows)
			}
			if s.code != "" && strings.Contains(written, glyphsOf(c, s.code)) {
				t.Errorf("the code is in small letters in %dx%d", size.cols, size.rows)
			}
		}
	}
}

func glyphsOf(c *canvas, text string) string {
	var out strings.Builder
	for _, r := range text {
		out.WriteRune(rune(private + c.character(r)))
	}
	return out.String()
}

func TestEveryWordOfOursIsInTheFont(t *testing.T) {
	for name, s := range screens("ABCD-EFGH") {
		for _, r := range s.String() {
			if !strings.ContainsRune(characters, r) {
				t.Errorf("%s has %q, which art/characters.txt lacks", name, r)
			}
		}
	}
	small, large := arts(t)
	for _, a := range []*art{small, large} {
		if got, want := a.text.Bounds().Dx(), len([]rune(characters))*a.width; got != want {
			t.Errorf("art/make.py did not draw characters.txt: %d pixels, not %d", got, want)
		}
	}
}

func TestACodeOfUnknownLettersIsStillShown(t *testing.T) {
	_, large := arts(t)
	c := newCanvas(large, 120, 33)
	c.draw(screen{title: "Code", code: "é?ab"}, "https://forja.example")
	if !strings.Contains(c.String(), glyphsOf(c, "é?ab")) {
		t.Error("the code is not shown")
	}
}

func TestAnUnfitMachineIsPromisedNoCode(t *testing.T) {
	all := screens("ABCD-EFGH")
	if text := all["unfit"].String(); strings.Contains(text, "código novo") || !strings.Contains(text, "Desligue a máquina") {
		t.Error(text)
	}
	if text := all["failure"].String(); !strings.Contains(text, "código novo") {
		t.Error(text)
	}
}
