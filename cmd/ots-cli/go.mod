module github.com/edsilegxrepo/ots/cmd/ots-cli

go 1.27

replace (
	github.com/edsilegxrepo/ots => ../..
	github.com/edsilegxrepo/ots/pkg/client => ../../pkg/client
	github.com/edsilegxrepo/ots/pkg/customization => ../../pkg/customization
)

require (
	github.com/edsilegxrepo/ots v1.50.1
	github.com/edsilegxrepo/ots/pkg/client v0.0.0-20260812030811-13517ead49c7
	github.com/spf13/cobra v1.10.2
	github.com/stretchr/testify v1.12.1
	golang.org/x/term v0.48.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/coreos/go-oidc/v3 v3.21.0 // indirect
	github.com/edsilegxrepo/ots/pkg/customization v0.0.0-20260812030811-13517ead49c7 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/redis/go-redis/v9 v9.24.1 // indirect
	github.com/spf13/pflag v1.1.0 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)
