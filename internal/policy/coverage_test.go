package policy

import (
	"slices"
	"testing"
)

func TestCoverageAcrossLists(t *testing.T) {
	c := Config{Scene: Follow, Mode: "rule", Local: []Rule{
		{ID: "suffix", Kind: "DOMAIN-SUFFIX", Value: "corp.test", Target: Direct},
		{ID: "host", Kind: "DOMAIN", Value: "www.corp.test", Target: Block},
		{ID: "first", Kind: "IP-CIDR", Value: "10.0.0.0/8", Target: Direct, NoResolve: true},
		{ID: "shouldResolve", Kind: "IP-CIDR", Value: "10.3.0.0/16", Target: Block},
		{ID: "covered", Kind: "IP-CIDR", Value: "10.3.2.0/24", Target: Direct},
		{ID: "except", Kind: "DOMAIN", Value: "notcorp.test", Target: Block},
		{ID: "end", Kind: "MATCH", Target: Block},
	}}
	table, err := Compile(c, []Rule{{ID: "later", Kind: "PROCESS-NAME", Value: "Sample", Target: Direct}})
	if err != nil || !slices.Equal(table.Warnings, []string{"host", "covered", "later"}) {
		t.Fatal(err, table.Warnings)
	}
}
