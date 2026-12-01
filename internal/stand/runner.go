package stand

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// ExecRunner runs the docker CLI. It is the only process Specter starts.
// Arguments come from Stand's fixed command builders, never from a shell.
type ExecRunner struct {
	// Progress, if set, receives docker's stderr (build and pull progress).
	Progress io.Writer
}

// Docker runs `docker args...` in dir with COMPOSE_* variables removed.
func (r ExecRunner) Docker(ctx context.Context, dir string, args ...string) ([]byte, error) {
	return r.DockerInput(ctx, dir, nil, args...)
}

// DockerInput is Docker with stdin; nil stdin reads nothing.
func (r ExecRunner) DockerInput(ctx context.Context, dir string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = dir
	cmd.Env = filteredEnv(os.Environ())
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout bytes.Buffer
	stderr := &tailBuffer{max: 4 << 10}
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	if r.Progress != nil {
		cmd.Stderr = io.MultiWriter(r.Progress, stderr)
	}
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("docker %s: %w\n%s", verb(args), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// verb is a short description of a docker invocation for error messages.
func verb(args []string) string {
	if s := subcommandOf(args); s != "" {
		return args[0] + " " + s
	}
	return strings.Join(args, " ")
}

func subcommandOf(args []string) string {
	if len(args) == 0 || args[0] != "compose" {
		return ""
	}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--project-name", "--project-directory", "-f":
			i++
		default:
			return args[i]
		}
	}
	return ""
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return string(t.buf) }
