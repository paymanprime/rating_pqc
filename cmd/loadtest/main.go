// Command loadtest: see internal/tools/loadtest.
package main

import (
	"os"

	"github.com/paymanprime/rating_pqc/internal/tools/loadtest"
)

func main() { os.Exit(loadtest.Main(os.Args[1:])) }
