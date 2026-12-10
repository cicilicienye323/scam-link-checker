package checker

import (
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Lists come from Interisle Consulting Group, "Phishing Landscape 2024" (23 July 2024),
// built from 3.9 million phishing reports between May 2023 and April 2024.
// limit: the lists are fixed in code; to raise them, copy the tables of the next yearly report.

// freeHostingSuffixes are the subdomain services named on pages 18 (top ten providers, 90% of
// subdomain phishing) and 20 (IPFS gateways). Blogger on country suffixes is matched in generalSigns.
var freeHostingSuffixes = []string{
	"blogspot.com", "web.app", "firebaseapp.com", "page.link", "googleapis.com", "appspot.com",
	"doubleclick.net", "business.site",
	"duckdns.org",
	"weeblysite.com", "weebly.com",
	"pages.dev", "workers.dev", "trycloudflare.com",
	"za.com", "sa.com", "ru.com", "com.de", "us.com", "uk.com", "de.com", "br.com", "jp.net", "eu.com",
	"cn.com", "gb.net", "uk.net", "kr.com", "jpn.com", "ae.org",
	"000webhostapp.com", "preview-domain.com", "96.lt",
	"github.io",
	"wixsite.com", "filesusr.com", "usrfiles.com",
	"repl.co",
	"dweb.link", "ipfs.io", "cf-ipfs.com", "cloudflare-ipfs.com", "nftstorage.link", "infura-ipfs.io",
	"fleek.co", "fleek.cool",
}

// riskyTLDs are the 25 gTLDs with the highest phishing domain scores (page 16), plus shop,
// where 100% of phishing domains were registered on purpose (page 13).
var riskyTLDs = []string{
	"lol", "bond", "support", "top", "sbs", "quest", "best", "finance", "pics", "life", "club", "fyi",
	"win", "live", "xyz", "buzz", "autos", "click", "ink", "zone", "icu", "monster", "cfd", "beauty",
	"homes", "shop",
}

// generalSigns returns the free hosting service and the risky TLD the host uses, if any.
func generalSigns(host string) (freeHosting, riskyTLD string) {
	for _, s := range freeHostingSuffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			freeHosting = s
			break
		}
	}
	// The public suffix list no longer carries blogspot.<country>, so Blogger is the label before the suffix.
	if suffix, _ := publicsuffix.PublicSuffix(host); freeHosting == "" && strings.HasSuffix(host, ".blogspot."+suffix) {
		freeHosting = "blogspot." + suffix
	}
	if tld := host[strings.LastIndex(host, ".")+1:]; slices.Contains(riskyTLDs, tld) {
		riskyTLD = tld
	}
	return freeHosting, riskyTLD
}
