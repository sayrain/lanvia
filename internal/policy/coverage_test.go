package policy

import (
	"maps"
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
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(table.shadow, map[int]int{3: 2, 6: 5, 10: 8}) {
		t.Fatal(table.shadow)
	}
}

func TestCoveragePreservesFirstFullCondition(t *testing.T) {
	table, err := Compile(Config{Scene: Follow, Mode: "rule", Local: []Rule{
		{Kind: "DOMAIN", Value: "sub.test", Target: Direct},
		{Kind: "DOMAIN-SUFFIX", Value: "test", Target: Block},
		{Kind: "DOMAIN", Value: "SUB.test.", Target: Direct},
		{Kind: "DOMAIN-KEYWORD", Value: "Key", Target: Block},
		{Kind: "DOMAIN-SUFFIX", Value: "hockey.example", Target: Direct},
		{Kind: "DOMAIN-KEYWORD", Value: "keys", Target: Block},
		{Kind: "DOMAIN-SUFFIX", Value: "example", Target: Direct},
		{Kind: "MATCH", Target: Block},
		{Kind: "DOMAIN", Value: "mykey.example", Target: Direct},
		{Kind: "MATCH", Target: Direct},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Exact host never implies a whole suffix. Neither the later suffix nor
	// MATCH can replace an earlier exact host or literal keyword.
	if !maps.Equal(table.shadow, map[int]int{4: 2, 6: 5, 7: 5, 10: 5, 11: 9}) {
		t.Fatal(table.shadow)
	}
}

func TestKeywordIndexAgreesWithOrderedScan(t *testing.T) {
	var entries []entry
	for _, r := range []Rule{
		{Kind: "DOMAIN-KEYWORD", Value: "End", Target: Direct},
		{Kind: "DOMAIN-KEYWORD", Value: "long", Target: Block},
		{Kind: "DOMAIN-SUFFIX", Value: "example.test", Target: "group"},
		{Kind: "DOMAIN-KEYWORD", Value: "start", Target: Direct},
		{Kind: "DOMAIN-KEYWORD", Value: "lo", Target: Direct},
		{Kind: "DOMAIN-KEYWORD", Value: "END", Target: Block},
		{Kind: "DOMAIN", Value: "start.test", Target: Block},
		{Kind: "MATCH", Target: "other"},
		{Kind: "DOMAIN-KEYWORD", Value: "test", Target: Block},
	} {
		e, err := parse(r)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	idx := indexRules(entries)
	for _, host := range []string{"long.end", "start.example.test", "lo-long.test", "start.test", "lo.test", "end", "ordinary.test", "notlong.test"} {
		d := Destination{Host: host}
		for limit := 0; limit <= len(entries); limit++ {
			want := -1
			for i, e := range entries[:limit] {
				if e.matches(d) {
					want = i
					break
				}
			}
			if got := idx.firstBefore(d, limit); got != want {
				t.Fatalf("host=%s limit=%d got %d want %d", host, limit, got, want)
			}
		}
	}
}
