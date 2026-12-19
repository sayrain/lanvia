package catalog

import "testing"

func TestRegionFromName(t *testing.T) {
	for _, c := range []struct{ name, want string }{
		{"🇭🇰 香港 01", "香港"},
		{"🇨🇳 台湾 01", "台湾"}, // provider flags Taiwan as CN; the local name wins
		{"🇸🇬 新加坡 01", "新加坡"},
		{"🇯🇵 日本 01", "日本"},
		{"🇺🇲 美国 01", "美国"}, // UM flag, but the local name wins
		{"🇭🇰 套餐到期日期：2027-01-26", "香港"}, // info node: flag fallback
		{"🇮🇩 印度尼西亚 01", "印度尼西亚"},    // longer name before 印度
		{"🇽🇰 科索沃", "XK"},               // unknown flag falls back to ISO code
		{"plain node", ""},
	} {
		if got := regionFromName(c.name); got != c.want {
			t.Errorf("regionFromName(%q) = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestImportDerivesRegionFromName(t *testing.T) {
	source := "proxies: [{name: '🇸🇬 新加坡 01', type: trojan, server: edge.example, port: 443, password: mock, sni: tls.example}]"
	p, err := Parse("demo", source, true)
	if err != nil || len(p.Nodes) != 1 || p.Nodes[0].Region != "新加坡" {
		t.Fatalf("region not derived: %+v %v", p.Nodes, err)
	}
	sealed, err := p.SealedSource()
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := Parse("demo", sealed, true)
	if err != nil || len(reopened.Nodes) != 1 || reopened.Nodes[0].Region != "新加坡" {
		t.Fatal("region lost on reimport")
	}
}
