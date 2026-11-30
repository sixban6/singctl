module singctl

go 1.27.4

require (
	github.com/mattn/go-runewidth v0.0.31
	github.com/showwin/speedtest-go v1.8.3
	github.com/sixban6/singgen v1.18.4
	github.com/spf13/cobra v1.10.2
	github.com/ulikunitz/xz v0.5.18
	golang.org/x/crypto v0.59.0
	golang.org/x/sys v0.50.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/clipperhouse/uax29/v2 v2.7.0 // indirect
	github.com/goccy/go-json v0.12.0 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/spf13/pflag v1.1.0 // indirect
)

replace github.com/goccy/go-json => ./third_party/goccy_gojson_shim
