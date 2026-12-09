// Command identra is the thin CLI entrypoint; all wiring and composition live in internal/bootstrap.
package main

import (
	"fmt"
	"os"

	"github.com/DiogoBrazil/identra/internal/bootstrap"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	subcmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch subcmd {
	case "serve":
		err = bootstrap.RunServe()
	case "migrate":
		err = bootstrap.RunMigrate()
	case "bootstrap-admin":
		err = bootstrap.RunBootstrapAdmin(args)
	case "rotate-master-key":
		err = bootstrap.RunRotateMasterKey(args)
	case "healthcheck":
		err = bootstrap.RunHealthcheck()
	default:
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "identra %s failed: %v\n", subcmd, err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: identra <serve|migrate|bootstrap-admin|rotate-master-key|healthcheck>")
}
