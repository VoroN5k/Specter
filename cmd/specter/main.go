// Command specter is a defensive validation harness for the author's own
// applications running on a local, disposable stand. It only ever talks to
// loopback targets; see internal/scope.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/VoroN5k/specter/internal/scope"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage:
  specter version
  specter scope check <url>...   report whether URLs are in scope (no network access)
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// say writes CLI output; a failed write to stdout/stderr is not actionable.
func say(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		say(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		say(stdout, "specter %s\n", version)
		return 0
	case "scope":
		if len(args) < 3 || args[1] != "check" {
			say(stderr, usage)
			return 2
		}
		code := 0
		for _, raw := range args[2:] {
			if _, err := scope.ParseURL(raw); err != nil {
				say(stdout, "%s: out of scope (%v)\n", raw, err)
				code = 1
				continue
			}
			say(stdout, "%s: in scope\n", raw)
		}
		return code
	default:
		say(stderr, usage)
		return 2
	}
}
