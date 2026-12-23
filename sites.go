package main

// A bundle is a ready-made group of sites.
// "=host" matches exactly that host, "host" also matches its subdomains.
type bundle struct {
	id, name string
	rules    []string
}

// The Microsoft list comes from https://learn.microsoft.com/microsoft-365/enterprise/urls-and-ip-address-ranges
// It leaves out most of microsoft.com and live.com, which include Copilot chat and other unrelated services.
var bundles = []bundle{
	{"wikipedia", "Wikipedia and Vikidia", []string{"wikipedia.org", "wikimedia.org", "vikidia.org"}},
	{"search", "Google Search, SafeSearch forced", []string{"=google.com", "=www.google.com", "=google.fr", "=www.google.fr", "=consent.google.com", "gstatic.com"}},
	{"school_fr", "Pronote, EduConnect, Lumni", []string{"index-education.net", "index-education.com", "education.gouv.fr", "lumni.fr"}},
	{"khan", "Khan Academy", []string{"khanacademy.org", "kastatic.org", "kasandbox.org"}},
	// Firefox translates on the PC itself. These only provide its language files and their signatures.
	// Never add translate.google.com or translate.goog: they open any website inside themselves.
	{"translate", "Page translation (Firefox)", []string{"=firefox.settings.services.mozilla.com",
		"=firefox-settings-attachments.cdn.mozilla.net", "=content-signature-2.cdn.mozilla.net"}},
	{"microsoft365", "Microsoft 365 (PowerPoint, Word, OneDrive, Outlook, Teams)", []string{"cloud.microsoft", "static.microsoft", "usercontent.microsoft", "office.com", "office.net", "office365.com", "microsoft365.com", "officeapps.live.com", "office.live.com", "onedrive.live.com", "storage.live.com", "login.live.com", "account.live.com", "g.live.com", "=apis.live.net", "onedrive.com", "1drv.com", "1drv.ms", "sharepoint.com", "sharepointonline.com", "svc.ms", "sfx.ms", "onenote.com", "onenote.net", "msocdn.com", "microsoftonline.com", "microsoftonline-p.com", "msauth.net", "msftauth.net", "msauthimages.net", "msftauthimages.net", "msftidentity.com", "msecnd.net", "=ajax.aspnetcdn.com", "=spoprod-a.akamaihd.net", "=login.windows.net", "=aka.ms", "=www.microsoft.com", "login.microsoft.com", "auth.microsoft.com", "graph.microsoft.com", "go.microsoft.com", "teams.microsoft.com", "officeclient.microsoft.com", "officeredir.microsoft.com", "office.microsoft.com", "appsforoffice.microsoft.com", "c1.microsoft.com", "aria.microsoft.com", "events.data.microsoft.com"}},
}

// Browser background chatter that would only clutter the blocked list. Keep shared hosts that sites
// need, like fonts.googleapis.com, out of here: hiding them makes a broken site impossible to diagnose.
var noise = []string{"mozilla.com", "mozilla.org", "mozilla.net", "firefox.com", "gvt1.com", "gvt2.com", "safebrowsing.googleapis.com", "update.googleapis.com", "content-autofill.googleapis.com", "optimizationguide-pa.googleapis.com", "doubleclick.net", "google-analytics.com", "googletagmanager.com"}

// Addresses that force safe search.
var safe = map[string]string{
	"duckduckgo.com":           "safe.duckduckgo.com",
	"www.duckduckgo.com":       "safe.duckduckgo.com",
	"www.bing.com":             "strict.bing.com",
	"bing.com":                 "strict.bing.com",
	"youtube.com":              "restrict.youtube.com",
	"www.youtube.com":          "restrict.youtube.com",
	"m.youtube.com":            "restrict.youtube.com",
	"youtubei.googleapis.com":  "restrict.youtube.com",
	"youtube.googleapis.com":   "restrict.youtube.com",
	"www.youtube-nocookie.com": "restrict.youtube.com",
}
