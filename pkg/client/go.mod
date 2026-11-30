module github.com/edsilegxrepo/ots/pkg/client

go 1.27

replace github.com/edsilegxrepo/ots/pkg/customization => ../customization

require (
	github.com/edsilegxrepo/ots/pkg/customization v0.0.0-20260812030811-13517ead49c7
	github.com/sirupsen/logrus v1.10.2
	github.com/stretchr/testify v1.12.1
	golang.org/x/crypto v0.59.0
)

require (
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/sys v0.50.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)
