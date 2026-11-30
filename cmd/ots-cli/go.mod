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
	github.com/sirupsen/logrus v1.10.2
	github.com/spf13/cobra v1.10.2
	github.com/stretchr/testify v1.12.1
)

require (
	github.com/edsilegxrepo/ots/pkg/customization v0.0.0-20260812030811-13517ead49c7 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/kr/pretty v0.3.1 // indirect
	github.com/spf13/pflag v1.1.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	gopkg.in/check.v1 v1.0.0-20201130134442-10cb98267c6c // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)
