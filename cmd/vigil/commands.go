package main

// OZ-018: every command package registers itself via init(); the blank
// imports below wire them all into the single binary.
import (
	_ "github.com/atg06/vigil/pkg/audit/tlsaudit"
	_ "github.com/atg06/vigil/pkg/audit/webposture"
	_ "github.com/atg06/vigil/pkg/code/deps"
	_ "github.com/atg06/vigil/pkg/code/secrets"
	_ "github.com/atg06/vigil/pkg/recon/ports"
	_ "github.com/atg06/vigil/pkg/recon/probe"
	_ "github.com/atg06/vigil/pkg/recon/subdomain"
	_ "github.com/atg06/vigil/pkg/templates"
	_ "github.com/atg06/vigil/pkg/workflow"
)
