module example.test/app

go 1.27

require golang.org/x/crypto v0.59.0 // indirect

require (
	github.com/cloudflare/circl v1.6.5
	example.test/other v1.0.0 // indirect
)

replace example.test/other => ../other
