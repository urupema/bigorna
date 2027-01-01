package main

import (
	"fmt"
	"log"
	"net/url"
	"strings"
	"unicode"

	"rsc.io/qr"
)

// What the person reads is in PT-BR, like the Forja's pages.

// screen is what the person reads at one moment.
type screen struct {
	title string
	code  string
	// lines are what to do or to know, and notes what may be needed.
	lines, notes []string
	// record ends the screen: what the machine and the ISO are, for whoever helps or audits.
	record string
}

func say(title string, lines ...string) screen { return screen{title: title, lines: lines} }

// String is the screen for the log, and for a console that cannot draw it.
func (s screen) String() string { return strings.Join(s.text(), " | ") }

func (s screen) text() []string {
	lines := []string{s.title}
	if s.code != "" {
		lines = append(lines, s.code)
	}
	for _, line := range append(append(append([]string{}, s.lines...), s.notes...), s.record) {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// codeScreen is the one the person acts on. forja is the address of the site.
func codeScreen(machine Machine, code, forja string) screen {
	s := screen{
		title: "Digite este código no Forja",
		code:  printable(code),
		lines: []string{
			"1. Abra " + strings.TrimPrefix(forja, "https://") + " ou leia o QR code.",
			"2. Em Nós, escolha Conectar nó e digite o código.",
			"3. Confira a máquina e escolha o disco. Só ele será apagado.",
			"",
			"Só digite um código que você está vendo na sua máquina.",
		},
		record: record(machine),
	}
	for _, disk := range machine.Disks {
		details := []string{printable(disk.Model), fmt.Sprintf("%d GB", disk.Size/1e9)}
		if serial := printable(disk.Serial); serial != "" {
			details = append(details, "série "+serial)
		} else if wwid := printable(disk.WWID); wwid != "" {
			details = append(details, "WWID "+wwid)
		}
		s.notes = append(s.notes, "Disco: "+strings.Join(details, ", "))
	}
	s.notes = append(s.notes, "Nada foi apagado ainda.")
	return s
}

// provingScreen has the Urupema's words for what is checked, which its brand keeps for
// where something really is.
func provingScreen(machine Machine) screen {
	return screen{
		title:  "Comprovando a máquina",
		lines:  []string{"O TPM dela mostra ao Forja que ela ligou com esta ISO, sem alterações.", "", "O que passa, passa com prova."},
		notes:  []string{"Nada foi apagado ainda."},
		record: record(machine),
	}
}

// Set by image/build.sh.
var isoVersion, talosVersion = "de teste", ""

func record(machine Machine) string {
	parts := []string{"ISO " + isoVersion}
	if talosVersion != "" {
		parts = append(parts, "Talos "+strings.TrimPrefix(talosVersion, "v"))
	}
	if serial := printable(machine.Serial); serial != "" {
		parts = append(parts, "série "+serial)
	}
	return strings.Join(parts, " · ")
}

// site is the Forja's address, from the one the machine enrolls at.
func site(enroll string) string {
	u, err := url.Parse(enroll)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// printable drops control characters: a disk's model comes from its firmware, and an
// escape sequence in it would draw on the screen.
func printable(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s))
}

func logf(format string, args ...any) { log.Printf(format, args...) }

// draw lays a screen out on a canvas: the Forja's logo, the code as large as it fits, and
// the QR code of the Forja's address beside them when there is room.
func (c *canvas) draw(s screen, forja string) {
	// The brand's margin is a fifteenth of the width.
	left, top := max(c.cols/15, 3), 2
	if c.rows < 33 {
		top = 1
	}
	width := c.cols - 2*left
	if s.code != "" {
		if code, err := qr.Encode(forja, qr.L); err == nil {
			const quiet = 4 // Light modules around it.
			// A module is as wide as a cell, and half as high.
			size := code.Size + 2*quiet
			if room := width - size - 3; room >= 60 {
				x := c.cols - left - size
				c.picture(x, top, size*c.art.width, size*c.art.width, plain, func(x, y int) bool {
					return !code.Black(x/c.art.width-quiet, y/c.art.width-quiet)
				})
				c.text(x, top+(size+1)/2, size, "Abra o Forja no celular", muted)
				width = room
			}
		}
	}
	width = min(width, 76)

	logo := c.art.logo
	c.picture(left, top, logo.Bounds().Dx(), logo.Bounds().Dy(), plain, func(x, y int) bool { return white(logo, x, y) })
	y := top + (logo.Bounds().Dy()+c.art.height-1)/c.art.height + 2
	y = c.text(left, y, width, s.title, plain) + 1
	if s.code != "" {
		if across := len(s.code)*c.art.letter.X/c.art.width + 2; across <= width && c.art.writes(s.code) {
			high := c.art.letter.Y / c.art.height
			// The one thing in the brand's color: what asks for the person.
			bar := c.art.width / 2
			c.picture(left, y, bar, c.art.letter.Y, decision, func(x, y int) bool { return rounded(x, y, bar, c.art.letter.Y) })
			c.picture(left+2, y, len(s.code)*c.art.letter.X, c.art.letter.Y, plain, func(x, y int) bool {
				return c.art.code(rune(s.code[x/c.art.letter.X]), x%c.art.letter.X, y)
			})
			y += high + 1
		} else {
			y = c.text(left, y, width, s.code, plain) + 1
		}
	}
	for _, line := range s.lines {
		y = c.text(left, y, width, line, plain)
	}
	y++
	for _, note := range s.notes {
		y = c.text(left, y, width, note, muted)
	}
	c.text(left, max(y+1, c.rows-top-1), width, s.record, muted)
}

// rounded tells whether a pixel is in a bar with round ends.
func rounded(x, y, width, height int) bool {
	r := width / 2
	dy := max(r-y-1, y-(height-r), 0)
	dx := max(r-x-1, x-r)
	return dx*dx+dy*dy <= r*r-r || dy == 0
}
