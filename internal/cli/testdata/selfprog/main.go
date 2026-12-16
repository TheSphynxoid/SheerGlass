// Command selfprog stands in for sheerglass in the self-update tests: it
// prints its version, or keeps running until its input ends.
package main

import (
	"fmt"
	"io"
	"os"
	"time"
)

var version = "dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "hold" {
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	if version == "hang" {
		time.Sleep(time.Hour)
	}
	fmt.Println(version)
}
