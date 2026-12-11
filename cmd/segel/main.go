package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/kairxa/segel/internal/cli"
	"github.com/kairxa/segel/internal/proc"
)

func main() {
	origCore, err := proc.HardenProcess()
	if err != nil {
		fmt.Fprintf(os.Stderr, "segel: warning: process hardening incomplete: %v\n", err)
	}

	err = cli.Run(os.Args[1:], origCore, os.Stdin, os.Stdout, os.Stderr)
	if err == nil {
		return
	}

	var exitErr *cli.ExitError
	if errors.As(err, &exitErr) {
		if exitErr.Err != nil && !exitErr.Silent {
			fmt.Fprintf(os.Stderr, "segel: %v\n", exitErr.Err)
		}
		os.Exit(exitErr.Code)
	}

	fmt.Fprintf(os.Stderr, "segel: %v\n", err)
	os.Exit(1)
}
