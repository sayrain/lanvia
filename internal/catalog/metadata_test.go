package catalog

import (
	"math"
	"testing"
)

func TestUntrustedFeedMetadata(t *testing.T) {
	maxInt := int64(math.MaxInt64)
	nan := math.NaN()
	neg := int64(-1)
	for n, usage := range []Usage{
		{Upload: &maxInt, Download: &maxInt}, {Total: &neg}, {Upload: &neg}, {Reset: &maxInt}, {Expires: &neg}, {Balance: &nan},
	} {
		f := Feed{ID: "sample", Name: "sample", Text: "proxies: [{name: local, type: socks5, server: 127.0.0.1, port: 1080}]", Usage: usage}
		if f.Validate() == nil {
			t.Fatalf("untrusted metadata %d accepted", n)
		}
	}
}
