package main

import (
	"testing"

	"github.com/atg06/vigil/pkg/cli"
)

func TestOZ018_MainWired(t *testing.T) {
	if cli.Main([]string{"vigil", "version"}) != 0 {
		t.Fatal("version failed")
	}
}
