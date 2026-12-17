// Package templatesfs embeds the Vigil template library so the binary works
// with zero installation. OZ-016
package templatesfs

import "embed"

// FS holds every shipped template (templates/<category>/<id>.yaml).
//
//go:embed */*.yaml
var FS embed.FS
