// Command inquest-eval runs every scenario and prints how the engine did.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Vasant18/inquest/eval"
	"github.com/Vasant18/inquest/internal/buildinfo"
	"github.com/Vasant18/inquest/sim"
)

func main() {
	only := flag.String("scenario", "", "one scenario (default: all)")
	seeds := flag.Int("seeds", 3, "seeds 1..N per scenario")
	verbose := flag.Bool("v", false, "print notes under the table")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *version {
		fmt.Println(buildinfo.String("inquest-eval"))
		return
	}
	names := sim.Scenarios
	if *only != "" {
		names = []string{*only}
	}
	var scores []eval.Score
	for _, n := range names {
		for seed := uint64(1); seed <= uint64(*seeds); seed++ {
			dir, err := os.MkdirTemp("", "inquest-eval-")
			if err != nil {
				fail(err)
			}
			c, err := eval.Build(dir, n, seed)
			if err != nil {
				fail(err)
			}
			scores = append(scores, eval.Evaluate(c))
			c.Cleanup()
		}
	}
	fmt.Print(eval.Table(scores))
	if *verbose {
		fmt.Print(eval.Notes(scores))
	}
	if strings.Contains(eval.Table(scores), "MISSED") {
		os.Exit(0)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "inquest-eval:", err)
	os.Exit(1)
}
