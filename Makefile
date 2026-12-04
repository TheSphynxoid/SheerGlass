.PHONY: build gen test clean
export CGO_ENABLED=0

build:
	sh ./build.sh

gen:
	sh ./build.sh gen

test:
	go test ./...

clean:
	rm -rf bin
