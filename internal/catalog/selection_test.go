package catalog

import (
	"slices"
	"testing"

	"lanvia/internal/policy"
)

func TestCandidatePathTracksTransportAndNestedSelection(t *testing.T) {
	index := Index{
		Nodes: map[string]Node{"a": {ID: "a"}, "b": {ID: "b", UDP: true}},
		Groups: map[string]Group{
			"final":  {Kind: "select", Members: []string{"backup", policy.Direct}},
			"backup": {Kind: "fallback", Members: []string{"fast", policy.Direct, "a"}},
			"fast":   {Kind: "url-test", Members: []string{"b", "a"}},
		},
		Choices: map[string]string{},
		Health:  map[string]Health{"a": {Latency: 4}, "b": {Latency: 8}},
	}
	check := func(network string, want, path []string) {
		t.Helper()
		list, trace := index.Inspect("final", network)
		if !slices.Equal(list, want) || !slices.Equal(trace, path) || !slices.Equal(index.CandidatesFor("final", network), want) {
			t.Fatal(network, list, trace)
		}
		if network == "tcp" && !slices.Equal(index.GroupPaths()["final"], path) {
			t.Fatal("group preview disagreed with the matcher")
		}
	}
	check("tcp", []string{"a", "b", policy.Direct}, []string{"final", "backup", "fast", "a"})
	check("udp", []string{"b", policy.Direct}, []string{"final", "backup", "fast", "b"})
	index.Health["a"] = Health{Error: "timeout"}
	check("tcp", []string{"b", "a", policy.Direct}, []string{"final", "backup", "fast", "b"})
	index.Choices["final"] = policy.Direct
	check("tcp", []string{policy.Direct}, []string{"final", policy.Direct})
	index.Choices["final"] = "gone"
	check("tcp", nil, nil)
	if !slices.Equal(index.Groups["fast"].Members, []string{"b", "a"}) {
		t.Fatal("automatic ranking modified the stored member order")
	}
}
