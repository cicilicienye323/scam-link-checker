package checker

import (
	_ "embed"
	"encoding/json"
)

// brand is one entry of brands.json. Every entry cites the page that proves its official domains.
type brand struct {
	Name            string   `json:"name"`
	Keywords        []string `json:"keywords"`
	OfficialDomains []string `json:"officialDomains"`
	Source          string   `json:"source"`
}

//go:embed brands.json
var brandsJSON []byte

var brands = mustLoadBrands(brandsJSON)

func mustLoadBrands(data []byte) []brand {
	var list []brand
	if err := json.Unmarshal(data, &list); err != nil {
		panic("checker: invalid brands.json: " + err.Error())
	}
	return list
}

func (b brand) info() *BrandInfo {
	return &BrandInfo{Name: b.Name, OfficialDomains: b.OfficialDomains}
}
