package subdomain

// OZ-008: passive source (crt.sh) and takeover fingerprints.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/atg06/vigil/pkg/netx"
)

// ParseCrtSh parses crt.sh JSON output (array of {common_name, name_value}),
// stripping "*." prefixes, lowercasing, deduplicating and keeping only names
// below domain (the apex itself is excluded).
func ParseCrtSh(data []byte, domain string) ([]string, error) {
	domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	var entries []struct {
		CommonName string `json:"common_name"`
		NameValue  string `json:"name_value"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("crt.sh: invalid JSON: %w", err)
	}
	set := map[string]bool{}
	add := func(raw string) {
		for _, n := range strings.Split(raw, "\n") {
			n = strings.ToLower(strings.TrimSpace(n))
			for strings.HasPrefix(n, "*.") {
				n = n[2:]
			}
			n = strings.Trim(n, ".")
			if n == "" || strings.ContainsAny(n, " @/*") || !strings.HasSuffix(n, "."+domain) {
				continue
			}
			set[n] = true
		}
	}
	for _, e := range entries {
		add(e.CommonName)
		add(e.NameValue)
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// CrtSh is the crt.sh certificate transparency source.
type CrtSh struct {
	Client  *netx.Client
	BaseURL string // default https://crt.sh
}

func (c *CrtSh) Name() string { return "crt.sh" }

// Subdomains queries crt.sh for %.domain.
func (c *CrtSh) Subdomains(ctx context.Context, domain string) ([]string, error) {
	if c.Client == nil {
		return nil, fmt.Errorf("crt.sh: no HTTP client")
	}
	base := strings.TrimRight(c.BaseURL, "/")
	if base == "" {
		base = "https://crt.sh"
	}
	u := base + "/?q=" + url.QueryEscape("%."+domain) + "&output=json"
	resp, err := c.Client.Get(ctx, u)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("crt.sh: HTTP %d", resp.StatusCode)
	}
	return ParseCrtSh(resp.Body, domain)
}

var takeoverFingerprints = []struct{ suffix, service string }{
	{".s3.amazonaws.com", "AWS S3"},
	{".s3-website", "AWS S3 website"},
	{".elasticbeanstalk.com", "AWS Elastic Beanstalk"},
	{".cloudfront.net", "AWS CloudFront"},
	{".herokuapp.com", "Heroku"},
	{".herokudns.com", "Heroku"},
	{".github.io", "GitHub Pages"},
	{".gitlab.io", "GitLab Pages"},
	{".bitbucket.io", "Bitbucket"},
	{".azurewebsites.net", "Azure App Service"},
	{".cloudapp.net", "Azure Cloud Services"},
	{".cloudapp.azure.com", "Azure VM"},
	{".trafficmanager.net", "Azure Traffic Manager"},
	{".blob.core.windows.net", "Azure Blob Storage"},
	{".azureedge.net", "Azure CDN"},
	{".fastly.net", "Fastly"},
	{".pantheonsite.io", "Pantheon"},
	{".wordpress.com", "WordPress.com"},
	{".zendesk.com", "Zendesk"},
	{".myshopify.com", "Shopify"},
	{".ghost.io", "Ghost"},
	{".surge.sh", "Surge"},
	{".netlify.app", "Netlify"},
	{".netlify.com", "Netlify"},
	{".vercel.app", "Vercel"},
	{".readme.io", "Readme"},
	{".statuspage.io", "Statuspage"},
	{".helpscoutdocs.com", "Help Scout"},
	{".unbouncepages.com", "Unbounce"},
	{".uservoice.com", "UserVoice"},
	{".tumblr.com", "Tumblr"},
	{".fly.dev", "Fly.io"},
	{".cargocollective.com", "Cargo"},
	{".webflow.io", "Webflow"},
	{".agilecrm.com", "Agile CRM"},
	{".freshdesk.com", "Freshdesk"},
}

// TakeoverService reports whether cname points at a hosting service that is
// commonly involved in subdomain takeovers (fingerprint only, no verification).
func TakeoverService(cname string) (string, bool) {
	c := strings.ToLower(strings.TrimSuffix(cname, "."))
	if c == "" {
		return "", false
	}
	for _, f := range takeoverFingerprints {
		if strings.HasSuffix(c, f.suffix) || (strings.HasPrefix(f.suffix, ".s3-website") && strings.Contains(c, f.suffix)) {
			return f.service, true
		}
	}
	return "", false
}
