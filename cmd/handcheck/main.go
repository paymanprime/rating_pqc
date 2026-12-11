// Command handcheck: see internal/tools/handcheck.
package main

import (
	"os"

	"github.com/paymanprime/rating_pqc/internal/tools/handcheck"
)

func main() { os.Exit(handcheck.Main(os.Args[1:])) }
