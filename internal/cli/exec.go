package cli

import (
	"context"
	"io"
	"os/exec"
)

// Cmd is a program to run.
type Cmd struct {
	Name   string
	Args   []string
	Dir    string // "" = the current directory
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Runner runs programs (git, docker); tests fake it.
type Runner interface {
	Run(ctx context.Context, c Cmd) error
}

// ExecRunner runs programs on this machine.
type ExecRunner struct{}

// Run runs c and waits for it.
func (ExecRunner) Run(ctx context.Context, c Cmd) error {
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = c.Dir, c.Stdin, c.Stdout, c.Stderr
	return cmd.Run()
}
