package assets

import "embed"

//go:embed all:dist
var WebFS embed.FS

//go:embed ip2region.xdb
var IP2RegionXDB []byte

//go:embed cloud_cve_rules.json
var EmbeddedCloudCVERules []byte
