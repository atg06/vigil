package secrets

// OZ-012: built-in secret detection rules.

import (
	"regexp"

	"github.com/atg06/vigil/pkg/core"
)

// Rule describes one secret detector.
type Rule struct {
	ID       string
	Name     string
	Severity core.Severity
	Pattern  string   // RE2 regex
	Keywords []string // lowercase pre-filter; line must contain at least one (empty = always)
	Entropy  float64  // minimum Shannon entropy of the secret value (0 = none)
	Group    int      // capture group holding the secret (0 = whole match)

	re *regexp.Regexp
}

const (
	hi = core.High
	cr = core.Critical
	md = core.Medium
)

// Rules returns the built-in rule set (compiled copies).
func Rules() []Rule {
	out := make([]Rule, len(builtin))
	copy(out, builtin)
	return out
}

var builtin = []Rule{
	{ID: "aws-access-key", Name: "AWS access key ID", Severity: hi, Pattern: `\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b`, Keywords: []string{"akia", "asia", "abia", "acca"}, Entropy: 2.5, Group: 1},
	{ID: "aws-secret-key", Name: "AWS secret access key", Severity: cr, Pattern: `(?i)(?:aws|secret)[\w.-]{0,24}["']?\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']`, Keywords: []string{"aws", "secret"}, Entropy: 3.7, Group: 1},
	{ID: "github-pat", Name: "GitHub personal access token", Severity: cr, Pattern: `\b(ghp_[A-Za-z0-9]{36})\b`, Keywords: []string{"ghp_"}, Group: 1},
	{ID: "github-oauth", Name: "GitHub OAuth access token", Severity: cr, Pattern: `\b(gho_[A-Za-z0-9]{36})\b`, Keywords: []string{"gho_"}, Group: 1},
	{ID: "github-app-token", Name: "GitHub app/server token", Severity: cr, Pattern: `\b(gh[su]_[A-Za-z0-9]{36})\b`, Keywords: []string{"ghs_", "ghu_"}, Group: 1},
	{ID: "github-refresh-token", Name: "GitHub refresh token", Severity: hi, Pattern: `\b(ghr_[A-Za-z0-9]{36,76})\b`, Keywords: []string{"ghr_"}, Group: 1},
	{ID: "github-fine-grained-pat", Name: "GitHub fine-grained personal access token", Severity: cr, Pattern: `\b(github_pat_[A-Za-z0-9_]{70,100})\b`, Keywords: []string{"github_pat_"}, Group: 1},
	{ID: "gitlab-pat", Name: "GitLab personal access token", Severity: cr, Pattern: `\b(glpat-[A-Za-z0-9_-]{20})\b`, Keywords: []string{"glpat-"}, Group: 1},
	{ID: "gitlab-runner-token", Name: "GitLab runner registration token", Severity: hi, Pattern: `\b(GR1348941[A-Za-z0-9_-]{20})\b`, Keywords: []string{"gr1348941"}, Group: 1},
	{ID: "slack-token", Name: "Slack token", Severity: hi, Pattern: `\b(xox[abprs]-[A-Za-z0-9-]{10,72})\b`, Keywords: []string{"xox"}, Entropy: 2.5, Group: 1},
	{ID: "slack-app-token", Name: "Slack app-level token", Severity: hi, Pattern: `\b(xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)\b`, Keywords: []string{"xapp-"}, Group: 1},
	{ID: "slack-webhook", Name: "Slack incoming webhook URL", Severity: md, Pattern: `(https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9/_-]{20,})`, Keywords: []string{"hooks.slack.com"}, Group: 1},
	{ID: "stripe-live-key", Name: "Stripe live secret key", Severity: cr, Pattern: `\b(sk_live_[0-9a-zA-Z]{24,99})\b`, Keywords: []string{"sk_live_"}, Group: 1},
	{ID: "stripe-restricted-key", Name: "Stripe restricted live key", Severity: hi, Pattern: `\b(rk_live_[0-9a-zA-Z]{24,99})\b`, Keywords: []string{"rk_live_"}, Group: 1},
	{ID: "stripe-webhook-secret", Name: "Stripe webhook signing secret", Severity: hi, Pattern: `\b(whsec_[A-Za-z0-9]{32,64})\b`, Keywords: []string{"whsec_"}, Group: 1},
	{ID: "google-api-key", Name: "Google API key", Severity: hi, Pattern: `\b(AIza[0-9A-Za-z_-]{35})\b`, Keywords: []string{"aiza"}, Group: 1},
	{ID: "google-oauth-secret", Name: "Google OAuth client secret", Severity: hi, Pattern: `\b(GOCSPX-[A-Za-z0-9_-]{28})\b`, Keywords: []string{"gocspx-"}, Group: 1},
	{ID: "gcp-service-account", Name: "GCP service account key file", Severity: cr, Pattern: `("type"\s*:\s*"service_account")`, Keywords: []string{"service_account"}, Group: 1},
	{ID: "azure-storage-key", Name: "Azure storage account key", Severity: cr, Pattern: `(?i)AccountKey=([A-Za-z0-9+/]{86}==)`, Keywords: []string{"accountkey"}, Group: 1},
	{ID: "twilio-api-key", Name: "Twilio API key", Severity: hi, Pattern: `\b(SK[0-9a-f]{32})\b`, Keywords: []string{"sk"}, Entropy: 3.0, Group: 1},
	{ID: "twilio-account-sid", Name: "Twilio account SID", Severity: md, Pattern: `(?i)twilio[\w.-]{0,24}["']?\s*[:=]\s*["'](AC[0-9a-f]{32})["']`, Keywords: []string{"twilio"}, Group: 1},
	{ID: "sendgrid-key", Name: "SendGrid API key", Severity: hi, Pattern: `\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b`, Keywords: []string{"sg."}, Group: 1},
	{ID: "mailgun-key", Name: "Mailgun API key", Severity: hi, Pattern: `\b(key-[0-9a-f]{32})\b`, Keywords: []string{"key-"}, Entropy: 3.0, Group: 1},
	{ID: "npm-token", Name: "npm access token", Severity: cr, Pattern: `\b(npm_[A-Za-z0-9]{36})\b`, Keywords: []string{"npm_"}, Group: 1},
	{ID: "pypi-token", Name: "PyPI upload token", Severity: cr, Pattern: `\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})`, Keywords: []string{"pypi-"}, Group: 1},
	{ID: "discord-bot-token", Name: "Discord bot token", Severity: hi, Pattern: `\b([MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38})\b`, Keywords: []string{"."}, Entropy: 3.5, Group: 1},
	{ID: "discord-webhook", Name: "Discord webhook URL", Severity: md, Pattern: `(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,80})`, Keywords: []string{"discord"}, Group: 1},
	{ID: "telegram-bot-token", Name: "Telegram bot token", Severity: hi, Pattern: `\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b`, Keywords: []string{":aa"}, Group: 1},
	{ID: "openai-key", Name: "OpenAI API key", Severity: cr, Pattern: `\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}|sk-(?:proj|svcacct)-[A-Za-z0-9_-]{40,})`, Keywords: []string{"sk-"}, Group: 1},
	{ID: "anthropic-key", Name: "Anthropic API key", Severity: cr, Pattern: `\b(sk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{60,})`, Keywords: []string{"sk-ant-"}, Group: 1},
	{ID: "huggingface-token", Name: "Hugging Face access token", Severity: hi, Pattern: `\b(hf_[A-Za-z0-9]{34})\b`, Keywords: []string{"hf_"}, Group: 1},
	{ID: "shopify-access-token", Name: "Shopify access token", Severity: hi, Pattern: `\b(shpat_[a-fA-F0-9]{32})\b`, Keywords: []string{"shpat_"}, Group: 1},
	{ID: "shopify-shared-secret", Name: "Shopify app secret/custom token", Severity: hi, Pattern: `\b(shp(?:ss|ca|pa)_[a-fA-F0-9]{32})\b`, Keywords: []string{"shpss_", "shpca_", "shppa_"}, Group: 1},
	{ID: "square-access-token", Name: "Square access token", Severity: hi, Pattern: `\b(sq0atp-[0-9A-Za-z_-]{22}|EAAA[A-Za-z0-9_-]{60})\b`, Keywords: []string{"sq0atp-", "eaaa"}, Group: 1},
	{ID: "square-oauth-secret", Name: "Square OAuth secret", Severity: hi, Pattern: `\b(sq0csp-[0-9A-Za-z_-]{43})\b`, Keywords: []string{"sq0csp-"}, Group: 1},
	{ID: "paypal-braintree-token", Name: "PayPal Braintree access token", Severity: cr, Pattern: `\b(access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32})\b`, Keywords: []string{"access_token$"}, Group: 1},
	{ID: "heroku-api-key", Name: "Heroku API key", Severity: hi, Pattern: `(?i)heroku[\w.-]{0,24}["']?\s*[:=]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`, Keywords: []string{"heroku"}, Group: 1},
	{ID: "digitalocean-pat", Name: "DigitalOcean personal access token", Severity: cr, Pattern: `\b(dop_v1_[a-f0-9]{64})\b`, Keywords: []string{"dop_v1_"}, Group: 1},
	{ID: "digitalocean-oauth", Name: "DigitalOcean OAuth token", Severity: hi, Pattern: `\b(do[or]_v1_[a-f0-9]{64})\b`, Keywords: []string{"doo_v1_", "dor_v1_"}, Group: 1},
	{ID: "datadog-key", Name: "Datadog API/app key", Severity: hi, Pattern: `(?i)(?:datadog|(?:^|[^a-z])dd)[_-]?(?:api|app)?[_-]?key["']?\s*[:=]\s*["']?([a-f0-9]{32,40})\b`, Keywords: []string{"datadog", "dd_", "dd-"}, Entropy: 3.0, Group: 1},
	{ID: "newrelic-key", Name: "New Relic user API key", Severity: hi, Pattern: `\b(NRAK-[A-Z0-9]{27})\b`, Keywords: []string{"nrak-"}, Group: 1},
	{ID: "jwt", Name: "JSON Web Token", Severity: md, Pattern: `\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`, Keywords: []string{"eyj"}, Group: 1},
	{ID: "age-secret-key", Name: "age secret key", Severity: cr, Pattern: `\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b`, Keywords: []string{"age-secret-key"}, Group: 1},
	{ID: "private-key-rsa", Name: "RSA private key", Severity: cr, Pattern: `(-----BEGIN RSA PRIVATE KEY-----)`, Keywords: []string{"-----begin rsa"}, Group: 1},
	{ID: "private-key-ec", Name: "EC private key", Severity: cr, Pattern: `(-----BEGIN EC PRIVATE KEY-----)`, Keywords: []string{"-----begin ec"}, Group: 1},
	{ID: "private-key-openssh", Name: "OpenSSH private key", Severity: cr, Pattern: `(-----BEGIN OPENSSH PRIVATE KEY-----)`, Keywords: []string{"-----begin openssh"}, Group: 1},
	{ID: "private-key-pgp", Name: "PGP private key block", Severity: cr, Pattern: `(-----BEGIN PGP PRIVATE KEY BLOCK-----)`, Keywords: []string{"-----begin pgp"}, Group: 1},
	{ID: "private-key-dsa", Name: "DSA private key", Severity: cr, Pattern: `(-----BEGIN DSA PRIVATE KEY-----)`, Keywords: []string{"-----begin dsa"}, Group: 1},
	{ID: "private-key-pkcs8", Name: "PKCS#8 private key", Severity: cr, Pattern: `(-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----)`, Keywords: []string{"private key-----"}, Group: 1},
	{ID: "conn-sql", Name: "SQL database connection string with password", Severity: hi, Pattern: `(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mssql|sqlserver)://[^:/\s"'@]+:([^@\s"']{3,})@[^\s"']+`, Keywords: []string{"://"}, Entropy: 1.5, Group: 1},
	{ID: "conn-mongodb", Name: "MongoDB connection string with password", Severity: hi, Pattern: `(?i)\bmongodb(?:\+srv)?://[^:/\s"'@]+:([^@\s"']{3,})@[^\s"']+`, Keywords: []string{"mongodb"}, Entropy: 1.5, Group: 1},
	{ID: "conn-broker", Name: "Redis/AMQP connection string with password", Severity: hi, Pattern: `(?i)\b(?:rediss?|amqps?)://[^:/\s"'@]*:([^@\s"']{3,})@[^\s"']+`, Keywords: []string{"redis", "amqp"}, Entropy: 1.5, Group: 1},
	{ID: "basic-auth-url", Name: "Credentials embedded in URL", Severity: md, Pattern: `(?i)\bhttps?://[^:/\s"'@]+:([^@\s"'/]{3,})@[^\s"']+`, Keywords: []string{"://"}, Entropy: 1.5, Group: 1},
	{ID: "generic-secret", Name: "Generic hard-coded secret", Severity: md, Pattern: `(?i)(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|auth[_-]?key|private[_-]?key|access[_-]?key)[\w.-]*["']?\s*(?::=|=>|[:=])\s*["']([^"'\s]{8,128})["']`, Keywords: []string{"pass", "pwd", "secret", "token", "key"}, Entropy: 3.0, Group: 1},
}

func compileRules(rs []Rule) ([]Rule, error) {
	out := make([]Rule, len(rs))
	for i, r := range rs {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, err
		}
		r.re = re
		out[i] = r
	}
	return out, nil
}
