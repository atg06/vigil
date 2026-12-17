// Command vigil is the entry point. OZ-018
package main

import (
	"os"

	"github.com/atg06/vigil/pkg/cli"
)

func main() { os.Exit(cli.Main(os.Args)) }
