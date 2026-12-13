package shell

import (
	"encoding/base64"
	"strings"
	"unicode/utf16"
)

// PowerShellPayload wraps a command so that the shell process exits with the
// command's exit status.
//
// `$LASTEXITCODE` only tracks native programs, and PowerShell otherwise exits
// with 0 or 1 regardless of what the last command did. Resetting it first
// avoids inheriting a stale value, and an explicit `exit` inside the command
// still wins because it terminates the session before the guard runs.
func PowerShellPayload(command string) string {
	var b strings.Builder
	b.WriteString("$global:LASTEXITCODE = $null\n")
	b.WriteString(command)
	b.WriteString("\n$mothxOk = $?\n")
	b.WriteString("if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }\n")
	b.WriteString("if (-not $mothxOk) { exit 1 }\n")
	return b.String()
}

// EncodePowerShell renders a command for -EncodedCommand: UTF-16LE, base64.
// Encoding avoids a second round of quoting for quotes, newlines and non-ASCII
// text.
func EncodePowerShell(command string) (string, error) {
	return base64.StdEncoding.EncodeToString(utf16LE(PowerShellPayload(command))), nil
}

// DecodePowerShell is the inverse of EncodePowerShell. It exists for tests and
// diagnostics.
func DecodePowerShell(encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	if len(raw)%2 != 0 {
		return "", errOddUTF16
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i < len(raw); i += 2 {
		units = append(units, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	return string(utf16.Decode(units)), nil
}

type powerShellError string

func (e powerShellError) Error() string { return string(e) }

const errOddUTF16 = powerShellError("encoded PowerShell payload has an odd byte length")

func utf16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(units)*2)
	for _, unit := range units {
		out = append(out, byte(unit), byte(unit>>8))
	}
	return out
}
