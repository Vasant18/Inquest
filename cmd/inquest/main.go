// Command inquest investigates an incident from logs.
package main

import (
	"os"

	"github.com/Vasant18/inquest/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))
}
