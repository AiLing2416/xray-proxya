package qrcode

import (
	"errors"
	"fmt"
	"io"
	"strings"

	goqrcode "github.com/skip2/go-qrcode"
)

// MaxTerminalContentBytes is the maximum payload size (matching QR v40 Medium capacity)
// rendered as a terminal QR code. Payloads larger than this (such as REALITY links with
// ~2603-char pqv) exceed Medium QR capacity and cannot be rendered as a scannable terminal QR.
const MaxTerminalContentBytes = 2331

// ErrContentTooLong is returned when content exceeds terminal QR code capacity.
var ErrContentTooLong = errors.New("content too long for terminal QR code")

// RenderTerminal generates a compact, terminal-friendly QR code using Unicode half-block characters.
// By default (inverse = false), it outputs a positive QR code suited for dark-background terminals
// where character glyphs are light and the terminal background is dark.
// If inverse is true, the module mapping is inverted for light-background terminals.
func RenderTerminal(content string, inverse bool) (string, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return "", errors.New("cannot generate QR code for empty content")
	}
	if len(content) > MaxTerminalContentBytes {
		return "", fmt.Errorf("%w (%d bytes > %d byte limit)", ErrContentTooLong, len(content), MaxTerminalContentBytes)
	}

	q, err := goqrcode.New(content, goqrcode.Medium)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "too long") {
			return "", fmt.Errorf("%w: %v", ErrContentTooLong, err)
		}
		return "", err
	}

	return q.ToSmallString(inverse), nil
}

// PrintTerminal renders and writes the QR code directly to the provided writer.
func PrintTerminal(w io.Writer, content string, inverse bool) error {
	s, err := RenderTerminal(content, inverse)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, s)
	return err
}
