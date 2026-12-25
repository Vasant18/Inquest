// Command inquest-sim writes a scenario's raw logs and its truth.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Vasant18/inquest/internal/buildinfo"
	"github.com/Vasant18/inquest/sim"
)

func main() {
	name := flag.String("scenario", "", "scenario: "+strings.Join(sim.Scenarios, ", "))
	out := flag.String("out", "", "directory to write")
	seed := flag.Uint64("seed", 1, "random seed")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *version {
		fmt.Println(buildinfo.String("inquest-sim"))
		return
	}
	if *name == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: inquest-sim -scenario NAME -out DIR [-seed N]")
		os.Exit(2)
	}
	res, err := sim.Generate(*name, *seed)
	if err == nil {
		err = sim.Write(res, *out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "inquest-sim:", err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d files to %s\n", len(res.Files)+3, *out)
}
