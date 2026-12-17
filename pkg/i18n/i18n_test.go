package i18n

import "testing"

func TestOZ015_FallbackAndLang(t *testing.T) {
	defer SetLang("en")
	SetLang("tr")
	if T("cli.no_findings") != "bulgu yok" {
		t.Fatal(T("cli.no_findings"))
	}
	if T("cli.findings", 3) != "3 bulgu" {
		t.Fatal()
	}
	if T("nonexistent.key") != "nonexistent.key" {
		t.Fatal()
	}
	SetLang("xx")
	if Lang() != "en" || T("cli.no_findings") != "no findings" {
		t.Fatal()
	}
}

func TestOZ015_CatalogParity(t *testing.T) {
	en, tr := Keys("en"), Keys("tr")
	if len(en) != len(tr) || len(en) < 30 {
		t.Fatalf("%d %d", len(en), len(tr))
	}
	for i := range en {
		if en[i] != tr[i] {
			t.Fatalf("key mismatch %s %s", en[i], tr[i])
		}
	}
}
