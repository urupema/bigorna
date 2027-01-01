package main

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"image"
	_ "image/png"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux's console only writes characters, each of them of a font it may be given. So the
// logo and the large letters are characters too, made for each screen: one for each cell
// they cover. art/make.py draws what they are made of.

//go:embed art/characters.txt
var characters string

var (
	//go:embed art/text-16x32.png
	largeText []byte
	//go:embed art/code-16x32.png
	largeCode []byte
	//go:embed art/logo-16x32.png
	largeLogo []byte
	//go:embed art/text-8x16.png
	smallText []byte
	//go:embed art/code-8x16.png
	smallCode []byte
	//go:embed art/logo-8x16.png
	smallLogo []byte
)

const codeCharacters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"

// art is what the screens are drawn with, at one size of cell.
type art struct {
	width, height       int // Of a cell, in pixels.
	text, letters, logo image.Image
	letter              image.Point // The size of each of the letters.
}

func readArt(width, height int, text, letters, logo []byte) (*art, error) {
	a := &art{width: width, height: height}
	for _, one := range []struct {
		to   *image.Image
		from []byte
	}{{&a.text, text}, {&a.letters, letters}, {&a.logo, logo}} {
		var err error
		if *one.to, _, err = image.Decode(bytes.NewReader(one.from)); err != nil {
			return nil, err
		}
	}
	a.letter = image.Pt(a.letters.Bounds().Dx()/len(codeCharacters), a.letters.Bounds().Dy())
	return a, nil
}

func white(picture image.Image, x, y int) bool {
	level, _, _, _ := picture.At(x, y).RGBA()
	return level > 0x7fff
}

func (a *art) writes(code string) bool {
	return !strings.ContainsFunc(code, func(r rune) bool { return !strings.ContainsRune(codeCharacters, r) })
}

func (a *art) code(r rune, x, y int) bool {
	return white(a.letters, strings.IndexRune(codeCharacters, r)*a.letter.X+x, y)
}

// style is a color of the console's palette, which palette sets to the brand's.
type style byte

const (
	decision style = 1
	muted    style = 2
	plain    style = 7
	palette        = "\033]P00b0c0e\033]P1f2551c\033]P29aa0a8\033]P7f2f3f4"
)

// maxGlyphs is the console's largest font.
const maxGlyphs = 512

// canvas is the console's cells, and the font they are written with.
type canvas struct {
	art        *art
	cols, rows int
	cells      []cell
	glyphs     []string // The rows of pixels of each.
	known      map[string]int
}

type cell struct {
	glyph int
	style style
}

func newCanvas(a *art, cols, rows int) *canvas {
	c := &canvas{art: a, cols: cols, rows: rows, cells: make([]cell, cols*rows), known: map[string]int{}}
	for i := range len([]rune(characters)) {
		c.glyph(func(x, y int) bool { return white(a.text, i*a.width+x, y) })
	}
	return c
}

// glyph gives the one with these pixels, which it adds if it is new.
func (c *canvas) glyph(at func(x, y int) bool) int {
	stride := (c.art.width + 7) / 8
	pixels := make([]byte, stride*c.art.height)
	for y := range c.art.height {
		for x := range c.art.width {
			if at(x, y) {
				pixels[y*stride+x/8] |= 0x80 >> (x % 8)
			}
		}
	}
	i, ok := c.known[string(pixels)]
	if !ok {
		i = len(c.glyphs)
		c.glyphs, c.known[string(pixels)] = append(c.glyphs, string(pixels)), i
	}
	return i
}

func (c *canvas) set(x, y, glyph int, s style) {
	if x >= 0 && x < c.cols && y >= 0 && y < c.rows {
		c.cells[y*c.cols+x] = cell{glyph, s}
	}
}

// picture draws width by height pixels from the corner of a cell.
func (c *canvas) picture(x, y, width, height int, s style, at func(x, y int) bool) {
	for row := 0; row*c.art.height < height; row++ {
		for column := 0; column*c.art.width < width; column++ {
			c.set(x+column, y+row, c.glyph(func(px, py int) bool {
				px, py = px+column*c.art.width, py+row*c.art.height
				return px < width && py < height && at(px, py)
			}), s)
		}
	}
}

// text writes lines of at most width, and returns the row after them. A list's number
// stays alone on its left.
func (c *canvas) text(x, y, width int, text string, s style) int {
	indent := 0
	if len(text) > 3 && text[1:3] == ". " {
		indent = 3
	}
	column := 0
	for i, word := range strings.Fields(text) {
		runes := []rune(word)
		if column > 0 && column+1+len(runes) > width {
			column, y = indent, y+1
		} else if i > 0 {
			column++
		}
		for _, r := range runes {
			if column == width {
				column, y = indent, y+1
			}
			c.set(x+column, y, c.character(r), s)
			column++
		}
	}
	return y + 1
}

func (c *canvas) character(r rune) int {
	index := 0
	for _, known := range characters {
		if known == r {
			return c.glyph(func(x, y int) bool { return white(c.art.text, index*c.art.width+x, y) })
		}
		index++
	}
	return c.character('?')
}

// private is where the console finds the glyphs: the first characters of Unicode's private
// use area, as they are written by their number.
const private = 0xE000

// slot is where a glyph goes in the font. The console clears itself with the one at 32,
// whatever it is, so the space, the first of ours, trades places with it.
func slot(glyph int) int {
	switch glyph {
	case 0:
		return ' '
	case ' ':
		return 0
	}
	return glyph
}

func (c *canvas) String() string {
	var b strings.Builder
	var last style
	for y := range c.rows {
		fmt.Fprintf(&b, "\033[%d;1H", y+1)
		row := c.cells[y*c.cols : (y+1)*c.cols]
		end := len(row)
		for end > 0 && row[end-1].glyph == 0 { // The space, the first of characters.
			end--
		}
		for _, cell := range row[:end] {
			if cell.style != last && cell.glyph != 0 {
				fmt.Fprintf(&b, "\033[3%dm", cell.style)
				last = cell.style
			}
			b.WriteRune(rune(private + cell.glyph))
		}
	}
	return b.String()
}

const (
	kdFontOp     = 0x4B72 // KDFONTOP of linux/kd.h
	pioUnimap    = 0x4B67 // PIO_UNIMAP
	pioUnimapClr = 0x4B68 // PIO_UNIMAPCLR
)

// load gives the font to a console. It is the console's own: the others keep the kernel's.
func (c *canvas) load(tty uintptr) error {
	if len(c.glyphs) > maxGlyphs {
		return errors.New("the screen takes too many glyphs")
	}
	// The kernel takes every glyph in 32 rows.
	const rows = 32
	stride := (c.art.width + 7) / 8
	data := make([]byte, maxGlyphs*rows*stride)
	pairs := make([]struct{ unicode, glyph uint16 }, len(c.glyphs))
	for i, glyph := range c.glyphs {
		copy(data[slot(i)*rows*stride:], glyph)
		pairs[i].unicode, pairs[i].glyph = uint16(private+i), uint16(slot(i))
	}
	op := struct { // struct console_font_op
		op, flags, width, height, count uint32
		data                            *byte
	}{width: uint32(c.art.width), height: uint32(c.art.height), count: maxGlyphs, data: &data[0]}
	if err := ioctl(tty, kdFontOp, unsafe.Pointer(&op)); err != nil {
		return err
	}
	var hint [3]uint16 // struct unimapinit
	if err := ioctl(tty, pioUnimapClr, unsafe.Pointer(&hint)); err != nil {
		return err
	}
	table := struct { // struct unimapdesc
		count   uint16
		entries unsafe.Pointer
	}{uint16(len(pairs)), unsafe.Pointer(&pairs[0])}
	err := ioctl(tty, pioUnimap, unsafe.Pointer(&table))
	runtime.KeepAlive(data)
	runtime.KeepAlive(pairs)
	return err
}

func ioctl(fd, request uintptr, arg unsafe.Pointer) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, request, uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}

const (
	vtActivate        = 0x5606 // VT_ACTIVATE of linux/vt.h
	tioclinux         = 0x541C // TIOCLINUX of asm-generic/ioctls.h
	setKmsgRedirect   = 11     // TIOCL_SETKMSGREDIRECT of linux/tiocl.h
	kernelConsole     = 1
	enrollmentConsole = 5
	// largeFrom is the width, in pixels, from which the large cells leave room for the QR
	// code: 120 of them.
	largeFrom = 1920
)

// display is a console of its own. A machine without a screen still enrolls: the code is
// not a secret and is in the log too.
type display struct {
	path, forja  string
	small, large *art
	use          *art // The one that fits, once known; nil when the console takes no font.
	ready        bool
}

// show draws on a console of its own and brings it to the front; the kernel's messages,
// which would write over it, stay on the first one.
func show(dev, forja string) func(screen) {
	d := &display{path: fmt.Sprintf("%s/tty%d", dev, enrollmentConsole), forja: forja}
	var errs [2]error
	d.small, errs[0] = readArt(8, 16, smallText, smallCode, smallLogo)
	d.large, errs[1] = readArt(16, 32, largeText, largeCode, largeLogo)
	if err := errors.Join(errs[:]...); err != nil {
		logf("screen: %v", err)
		d.ready = true
	}
	return func(s screen) {
		logf("%s", s)
		if err := d.show(s); err != nil {
			logf("screen: %v", err)
		}
	}
}

func (d *display) show(s screen) error {
	tty, err := os.OpenFile(d.path, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer tty.Close()
	redirect := [2]byte{setKmsgRedirect, kernelConsole}
	if err := ioctl(tty.Fd(), tioclinux, unsafe.Pointer(&redirect)); err != nil {
		logf("screen: redirecting the kernel's messages: %v", err)
	}
	if err := unix.IoctlSetInt(int(tty.Fd()), vtActivate, enrollmentConsole); err != nil {
		logf("screen: %v", err)
	}
	if !d.ready {
		d.ready = true
		// With cells of a known width, how many there are tells the width of the screen.
		if err := newCanvas(d.small, 1, 1).load(tty.Fd()); err != nil {
			logf("screen: the font: %v", err)
		} else if d.use = d.small; cells(tty).X*d.small.width >= largeFrom {
			d.use = d.large
			if err := newCanvas(d.large, 1, 1).load(tty.Fd()); err != nil {
				logf("screen: the large font: %v", err)
				d.use = d.small
			}
		}
	}
	// UTF-8, the colors, clear, no cursor.
	const start = "\033%G" + palette + "\033[0m\033[2J\033[H\033[?25l"
	if d.use != nil {
		size := cells(tty)
		c := newCanvas(d.use, size.X, size.Y)
		c.draw(s, d.forja)
		if err = c.load(tty.Fd()); err == nil {
			_, err = tty.WriteString(start + c.String())
			return err
		}
	}
	// Without its font, the console still writes, with the kernel's.
	_, writeErr := tty.WriteString(start + "\n\n   FORJA\n\n   " + strings.Join(s.text(), "\n\n   ") + "\n")
	return errors.Join(err, writeErr)
}

// cells is how many columns and rows the console has, with the font it has now.
func cells(tty *os.File) image.Point {
	size, err := unix.IoctlGetWinsize(int(tty.Fd()), unix.TIOCGWINSZ)
	if err != nil || size.Col == 0 || size.Row == 0 {
		return image.Pt(80, 25)
	}
	return image.Pt(int(size.Col), int(size.Row))
}
