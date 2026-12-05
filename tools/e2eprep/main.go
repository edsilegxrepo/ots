// Command e2eprep generates ephemeral container_e2e materials and waits for service readiness cleanly in pure Go.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/edsilegxrepo/ots/pkg/e2eprep"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: e2eprep <generate|wait> [flags]")
		os.Exit(2)
	}

	ctx := context.Background()
	sub := os.Args[1]
	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	dir := fs.String("dir", "", "ephemeral container_e2e staging directory")
	composeFile := fs.String("compose-file", "tools/e2e-compose.yml", "docker compose file path")
	project := fs.String("project", "", "docker compose project name")
	profile := fs.String("profile", "all", "service profile to probe (all, redis-std, redis-ha, redis-cluster, memcached, ldap, authelia, mailpit)")
	if err := fs.Parse(os.Args[2:]); err != nil {
		os.Exit(2)
	}
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "--dir is required")
		os.Exit(2)
	}

	switch sub {
	case "generate":
		if _, err := e2eprep.Generate(ctx, *dir, e2eprep.Options{}); err != nil {
			fmt.Fprintf(os.Stderr, "e2eprep generate failed: %v\n", err)
			os.Exit(1)
		}
	case "wait":
		if *project == "" {
			fmt.Fprintln(os.Stderr, "--project is required for wait")
			os.Exit(2)
		}
		mPath := filepath.Join(*dir, "manifest.json")
		epPath := filepath.Join(*dir, "endpoints.json")
		m, err := e2eprep.LoadManifest(mPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "e2eprep wait load manifest failed: %v\n", err)
			os.Exit(1)
		}
		ep, err := e2eprep.WaitReadyProfile(ctx, m, *composeFile, *project, *profile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "e2eprep wait failed: %v\n", err)
			os.Exit(1)
		}
		_, _ = os.Stdout.WriteString(e2eprep.FormatExports(mPath, epPath, m.CAFile, ep))
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected generate or wait)\n", sub)
		os.Exit(2)
	}
}
