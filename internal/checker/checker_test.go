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

// A text-direction mark in the link would show the rest of the address reversed,
// so every Unicode Bidi_Control mark is written as %XX and the verdict stays the same.
func TestCheckWritesDirectionMarksAsCodes(t *testing.T) {
	marks := map[rune]string{
		'؜': "%D8%9C",
		'‎': "%E2%80%8E", '‏': "%E2%80%8F",
		'‪': "%E2%80%AA", '‫': "%E2%80%AB", '‬': "%E2%80%AC", '‭': "%E2%80%AD", '‮': "%E2%80%AE",
		'⁦': "%E2%81%A6", '⁧': "%E2%81%A7", '⁨': "%E2%81%A8", '⁩': "%E2%81%A9",
	}
	plain, err := Check("paypal.com/?q=moc.lapyap")
	if err != nil {
		t.Fatalf("Check without mark: %v", err)
	}
	for mark, code := range marks {
		in := "paypal.com/?q=" + string(mark) + "moc.lapyap"
		got, err := Check(in)
		if err != nil {
			t.Fatalf("Check(%q) error = %v", in, err)
		}
		if want := "https://paypal.com/?q=" + code + "moc.lapyap"; got.Link != want {
			t.Errorf("U+%04X: Link = %q, want %q", mark, got.Link, want)
		}
		if got.Verdict != plain.Verdict || got.Reason != plain.Reason {
			t.Errorf("U+%04X: verdict %s/%s, want %s/%s", mark, got.Verdict, got.Reason, plain.Verdict, plain.Reason)
		}
	}
}

// Only direction marks become codes; other letters in the query stay as they were pasted.
func TestCheckKeepsOtherLettersInQuery(t *testing.T) {
	const in = "tokobaju.co.id/?nama=café&kota=bаndung"
	got, err := Check(in)
	if err != nil {
		t.Fatalf("Check(%q) error = %v", in, err)
	}
	if want := "https://" + in; got.Link != want {
		t.Errorf("Link = %q, want %q", got.Link, want)
	}
}
