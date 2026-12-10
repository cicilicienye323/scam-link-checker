package checker

import (
	"reflect"
	"testing"
)

// SLC-13, AC-2: a link pasted without a scheme gives the same result as with https://,
// even when "://" appears later in the link, such as in a query value.
func TestCheckLinkWithSchemeInQuery(t *testing.T) {
	const loose = "bca.co.id/login?next=https://evil.com"
	const clean = "https://bca.co.id/login?next=https://evil.com"

	got, err := Check(loose)
	if err != nil {
		t.Fatalf("Check(%q) error = %v, want the result for %q", loose, err, clean)
	}
	want, err := Check(clean)
	if err != nil {
		t.Fatalf("Check(%q) error = %v", clean, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Check(%q) = %+v, want %+v", loose, got, want)
	}
	if got.Verdict != VerdictOfficial {
		t.Errorf("verdict = %q, want %q", got.Verdict, VerdictOfficial)
	}
}
