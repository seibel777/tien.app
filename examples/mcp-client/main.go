package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 {
		fmt.Fprintln(os.Stderr, "usage: go run ./examples/mcp-client <tien-binary> [repository-root]")
		os.Exit(2)
	}
	binary := os.Args[1]
	root := "."
	if len(os.Args) == 3 {
		root = os.Args[2]
	}

	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "tien-example-client", Version: "1"}, nil)
	command := exec.Command(binary, "mcp", "--root", root)
	command.Stderr = os.Stderr
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		os.Exit(1)
	}
	defer session.Close()

	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "tien_capabilities",
		Arguments: map[string]any{},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "call tien_capabilities:", err)
		os.Exit(1)
	}
	if result.IsError {
		fmt.Fprintln(os.Stderr, "tien_capabilities returned a tool error")
		os.Exit(1)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result.StructuredContent); err != nil {
		fmt.Fprintln(os.Stderr, "encode result:", err)
		os.Exit(1)
	}
}
