// Package skill carries the instructions for an AI agent inside the program,
// so `oct skill` always prints the text that matches the installed version.
package skill

import _ "embed"

//go:embed SKILL.md
var Text string
