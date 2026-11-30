module github.com/edsilegxrepo/ots/pkg/client

go 1.27

replace github.com/edsilegxrepo/ots/pkg/customization => ../customization

require (
	github.com/edsilegxrepo/ots/pkg/customization v0.0.0-20260812030811-13517ead49c7
	github.com/sirupsen/logrus v1.10.2
	github.com/stretchr/testify v1.12.1
)

require (
	github.com/kr/pretty v0.3.1 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/sys v0.50.0 // indirect
	gopkg.in/check.v1 v1.0.0-20201130134442-10cb98267c6c // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)
