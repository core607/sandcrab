//go:build !linux

package main

import "log"

func main() { log.Fatal("sandcrab-link requires Linux") }
