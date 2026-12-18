package main

import (
	"encoding/json"
	"fmt"
	"io"
	"lanvia/internal/build"
	"lanvia/internal/catalog"
	"lanvia/internal/policy"
	"os"
)

func main() {
	switch {
	case len(os.Args) == 2 && os.Args[1] == "version":
		fmt.Printf("Lanvia %s · API %s\n", build.Version, build.API)
	case len(os.Args) == 2 && os.Args[1] == "check-rules":
		b, err := io.ReadAll(io.LimitReader(os.Stdin, catalog.MaxBytes+1))
		if err != nil {
			os.Exit(1)
		}
		parsed, err := catalog.ParseRouting(string(b))
		if err != nil {
			fmt.Fprintln(os.Stderr, "未找到可用的规则列表")
			os.Exit(1)
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"rules": len(parsed.Rules), "skipped": parsed.Skipped, "groups": len(parsed.Exits), "issues": parsed.Issues})
	case len(os.Args) == 2 && os.Args[1] == "check":
		b, err := io.ReadAll(io.LimitReader(os.Stdin, catalog.MaxBytes+1))
		if err != nil {
			os.Exit(1)
		}
		parsed, err := catalog.Parse("local", string(b), false)
		if err != nil {
			fmt.Fprintln(os.Stderr, "配置无效或没有可用节点")
			os.Exit(1)
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"nodes": len(parsed.Nodes), "groups": len(parsed.Groups), "rules": len(parsed.Rules), "issues": parsed.Issues})
	case (len(os.Args) == 2 || len(os.Args) == 3) && os.Args[1] == "match":
		var doc struct {
			Policy      policy.Config      `json:"policy"`
			Destination policy.Destination `json:"destination"`
		}
		if json.NewDecoder(io.LimitReader(os.Stdin, 40<<20)).Decode(&doc) != nil {
			os.Exit(1)
		}
		doc.Policy.Scene = policy.Follow
		policy.Normalize(&doc.Policy)
		if len(os.Args) == 3 {
			doc.Destination.Host = os.Args[2]
		}
		if doc.Destination.Host == "" && !doc.Destination.IP.IsValid() {
			fmt.Fprintln(os.Stderr, "请在输入中提供 destination")
			os.Exit(1)
		}
		table, err := policy.Compile(doc.Policy, nil)
		if err != nil {
			os.Exit(1)
		}
		json.NewEncoder(os.Stdout).Encode(table.Match(doc.Destination, false))
	default:
		fmt.Println("lanvia version\nlanvia check < config.yaml\nlanvia check-rules < config.yaml\nlanvia match < request.json")
	}
}
