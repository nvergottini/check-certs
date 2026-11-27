package main

import (
	"os"

	"golang.org/x/term"
)

// terminalWidth returns the width in columns of the terminal f is attached
// to, or 0 if f is not a terminal.
func terminalWidth(f *os.File) int {
	fd := int(f.Fd())
	if !term.IsTerminal(fd) {
		return 0
	}
	width, _, err := term.GetSize(fd)
	if err != nil {
		return 0
	}
	return width
}
