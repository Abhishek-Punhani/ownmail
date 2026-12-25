// Package deploy holds the Terraform files, so that the program can bring them along.
package deploy

import "embed"

//go:embed all:dns all:hetzner all:aws all:gcp all:azure ownmail.service ownmail-gate.service install.sh
var Files embed.FS
