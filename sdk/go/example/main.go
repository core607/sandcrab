// This binary contains only guest-safe commands.
package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"os"

	"github.com/core607/sandcrab/sdk/go/sb"
)

type Games struct {
	Limit int `json:"limit" default:"10"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	tools, err := sb.NewWithGroups(
		[]sb.Group{{Name: "status", Description: "Check readiness"}},
		sb.Guest(sb.Command{Name: "games", Description: "Show the games limit"}, exe, func(ctx context.Context, g Games) ([]byte, error) { return json.Marshal(g) }),
		sb.Guest(sb.Command{Name: "status show"}, exe, func(ctx context.Context, _ struct{}) ([]byte, error) { return []byte("ready"), nil }),
	)
	if err != nil {
		return err
	}
	if len(os.Args) == 2 && os.Args[1] == "--manifest" {
		_, err = os.Stdout.Write(tools.Manifest())
		return err
	}
	return tools.Serve(context.Background(), os.Args[1:], os.Stdin, os.Stdout)
}
