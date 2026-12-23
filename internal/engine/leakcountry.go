package engine

import (
	_ "embed"
	"encoding/binary"
	"net/netip"
	"sort"

	"lanvia/internal/catalog"
)

// DB-IP IP to Country Lite, CC BY 4.0. See country/source.json and
// tools/countries.py. Only used to annotate diagnostic results, never routing.
//
//go:embed country/ranges.bin
var countryRanges string

func addProbeCountries(section event, suffix string, traces []traceResult) {
	for _, side := range []string{"proxy", "direct"} {
		addr, _ := section[side+suffix].(string)
		section[side+"Loc"] = probeCountry(addr, traces...)
	}
}

// Only a trace of the very same IP can supply its location. A DNS resolver
// or UDP exit can be in a different country from the selected node.
func probeCountry(address string, traces ...traceResult) string {
	ip, err := netip.ParseAddr(address)
	if err != nil || !catalog.PublicIP(ip) {
		return ""
	}
	for _, trace := range traces {
		code := trace.loc
		if trace.ip == address && len(code) == 2 && code != "XX" && code != "ZZ" &&
			code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' {
			return code
		}
	}
	ip = ip.Unmap()
	// The first four bytes give the IPv4 section length. Both tables are
	// sorted by inclusive end address in network byte order, followed by ISO2.
	data := countryRanges[4:]
	split := binary.BigEndian.Uint32([]byte(countryRanges[:4]))
	if ip.Is4() {
		data = data[:split]
	} else {
		data = data[split:]
	}
	key := string(ip.AsSlice())
	size := len(key) + 2
	i := sort.Search(len(data)/size, func(i int) bool {
		return data[i*size:i*size+len(key)] >= key
	})
	if i == len(data)/size {
		return ""
	}
	code := data[(i+1)*size-2 : (i+1)*size]
	if code == "ZZ" {
		return ""
	}
	return code
}
