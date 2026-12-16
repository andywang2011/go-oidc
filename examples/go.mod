module github.com/andywang2011/go-oidc/examples

go 1.27.5

require (
	github.com/andywang2011/go-oidc v0.7.1
	github.com/golang-jwt/jwt/v5 v5.4.0
)

require (
	github.com/andywang2011/go-httplib v0.5.0 // indirect
	github.com/andywang2011/go-logging v0.6.0 // indirect
	gopkg.in/natefinch/lumberjack.v2 v2.2.1 // indirect
)

// Build the examples against the library in this checkout. Delete this line
// when copying an example into your own project.
replace github.com/andywang2011/go-oidc => ../
