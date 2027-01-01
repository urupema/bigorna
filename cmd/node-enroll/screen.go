package main

import (
	"fmt"
	"log"
	"os"
	"strings"
	"unicode"
	"unsafe"

	"golang.org/x/sys/unix"
)

// What the person reads is in PT-BR, like the Forja's pages.

func codeScreen(machine Machine, code string) []string {
	lines := []string{
		"Digite este código no Forja:   " + printable(code),
		"Número de série: " + printable(machine.Serial),
		"Discos encontrados:",
	}
	for _, disk := range machine.Disks {
		details := []string{printable(disk.Model), fmt.Sprintf("%d GB", disk.Size/1e9)}
		if serial := printable(disk.Serial); serial != "" {
			details = append(details, "série "+serial)
		}
		if wwid := printable(disk.WWID); wwid != "" {
			details = append(details, "WWID "+wwid)
		}
		lines = append(lines, "  - "+strings.Join(details, ", "))
	}
	return append(lines, "Nada foi apagado ainda.")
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

const (
	vtActivate        = 0x5606 // VT_ACTIVATE of linux/vt.h
	tioclinux         = 0x541C // TIOCLINUX of asm-generic/ioctls.h
	setKmsgRedirect   = 11     // TIOCL_SETKMSGREDIRECT of linux/tiocl.h
	kernelConsole     = 1
	enrollmentConsole = 5
)

// show draws on a console of its own and brings it to the front; the kernel's messages,
// which would write over it, stay on the first one. A machine without a screen still
// enrolls: the code is not a secret and is in the log too.
func show(dev string) func(lines ...string) {
	return func(lines ...string) {
		logf("%s", strings.Join(lines, " | "))
		tty, err := os.OpenFile(fmt.Sprintf("%s/tty%d", dev, enrollmentConsole), os.O_WRONLY|unix.O_NOCTTY, 0)
		if err != nil {
			logf("screen: %v", err)
			return
		}
		defer tty.Close()
		redirect := [2]byte{setKmsgRedirect, kernelConsole}
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, tty.Fd(), tioclinux, uintptr(unsafe.Pointer(&redirect))); errno != 0 {
			logf("screen: redirecting the kernel's messages: %v", errno)
		}
		if err := unix.IoctlSetInt(int(tty.Fd()), vtActivate, enrollmentConsole); err != nil {
			logf("screen: %v", err)
		}
		// UTF-8, clear, home, no cursor.
		fmt.Fprint(tty, "\033%"+"G\033[2J\033[H\033[?25l\n\n   URUPEMA - CONECTAR MÁQUINA\n\n   "+strings.Join(lines, "\n\n   ")+"\n")
	}
}
