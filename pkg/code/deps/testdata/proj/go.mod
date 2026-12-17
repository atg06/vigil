module example.com/demo

go 1.24

require github.com/example/safe v1.5.0

require (
	github.com/example/webkit v1.3.0
	github.com/example/pseudo v0.0.0-20200101000000-abcdef123456 // indirect
	golang.org/x/fakelib v0.2.0
)

replace golang.org/x/fakelib => golang.org/x/fakelib v0.3.1
