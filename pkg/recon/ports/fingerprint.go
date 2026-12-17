package ports

// OZ-007: banner signatures, service risk table.

import (
	"regexp"
	"strings"

	"github.com/atg06/vigil/pkg/core"
)

type sig struct {
	name string
	re   *regexp.Regexp
}

func mk(name, pat string) sig { return sig{name: name, re: regexp.MustCompile(pat)} }

// Banners are matched as Latin-1 strings so binary bytes map 1:1 to runes.
// A capture group 1, when present, is the version string.
var signatures = []sig{
	mk("ssh", `^SSH-\d\.\d+-([^\r\n]+)`),
	mk("smtp", `(?i)^220[ -]([^\r\n]*(?:smtp|esmtp|postfix|exim|sendmail|qmail)[^\r\n]*)`),
	mk("ftp", `(?i)^220[ -]([^\r\n]*(?:ftp|filezilla)[^\r\n]*)`),
	mk("pop3", `(?i)^\+OK[ ]?([^\r\n]*)`),
	mk("imap", `(?i)^\* OK[ ]?([^\r\n]*)`),
	mk("http", `(?is)^HTTP/\d(?:\.\d)? \d{3}[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*?server:[ \t]*([^\r\n]+)`),
	mk("http", `^HTTP/\d`),
	mk("telnet", `^\xff[\xfb-\xfe]`),
	mk("vnc", `^RFB (\d{3}\.\d{3})`),
	mk("mysql", `(?s)^.\x00\x00\x00\x0a([0-9][\w.+~\-]*)`),
	mk("mysql", `(?i)is not allowed to connect to this (?:MySQL|MariaDB)`),
	mk("smb", `(?s)^\x00.{3}[\xfe\xff]SMB`),
	mk("amqp", `^AMQP`),
	mk("memcached", `^(?:VERSION (\S+)|STAT |CLIENT_ERROR)`),
	mk("rsync", `^@RSYNCD: (\S+)`),
	mk("nntp", `^20[01][ ]`),
	mk("sip", `^SIP/2\.0`),
	mk("rtsp", `^RTSP/\d`),
	mk("irc", `(?i)^(?::[^\r\n ]+ )?(?:NOTICE|\d{3}) |^ERROR :`),
	mk("xmpp", `(?i)<stream:stream`),
	mk("git", `^[0-9a-f]{4}(?:git|ERR)`),
	mk("svn", `^\( success \(`),
	mk("jdwp", `^JDWP-Handshake`),
	mk("redis", `^(?:-ERR |-NOAUTH |-DENIED |-WRONGPASS |\+PONG|-MISCONF )`),
	mk("elasticsearch", `(?i)"cluster_name"|X-elastic-product`),
	mk("docker", `"ApiVersion"|(?i)Docker/(\S+)`),
	mk("couchdb", `(?i)"couchdb"\s*:\s*"Welcome"|^Server: CouchDB/(\S+)`),
	mk("postgres", `(?s)^E.{4}SFATAL`),
	mk("rdp", `(?s)^\x03\x00\x00.\x02\xf0`),
	mk("mqtt", `^\x20\x02[\x00\x01][\x00-\x05]`),
	mk("teamspeak", `^TS3`),
	mk("zookeeper", `^imok`),
	mk("mongodb", `(?i)It looks like you are trying to access MongoDB over HTTP`),
	mk("kibana", `(?i)kbn-name|kbn-version`),
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// IdentifyBanner returns the service name and version from raw banner bytes.
func IdentifyBanner(b []byte) (service, version string) {
	if len(b) == 0 {
		return "", ""
	}
	s := latin1(b)
	for _, sg := range signatures {
		m := sg.re.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		if len(m) > 1 {
			for _, g := range m[1:] {
				if g != "" {
					version = strings.TrimSpace(g)
					break
				}
			}
		}
		return sg.name, version
	}
	return "", ""
}

// SignatureServices returns the distinct service names with banner signatures.
func SignatureServices() []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range signatures {
		if !seen[s.name] {
			seen[s.name] = true
			out = append(out, s.name)
		}
	}
	return out
}

func sanitizeBanner(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
	}
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == '\r':
		case c == '\n' || c == '\t':
			sb.WriteByte(' ')
		case c >= 0x20 && c < 0x7f:
			sb.WriteByte(c)
		default:
			sb.WriteByte('.')
		}
	}
	return strings.TrimSpace(sb.String())
}

type risk struct {
	sev  core.Severity
	name string
	desc string
	fix  string
}

// risky lists services that should rarely be reachable from untrusted networks.
var risky = map[string]risk{
	"telnet":        {core.High, "Telnet service exposed", "Telnet transmits credentials and session data in clear text and is a frequent target of brute force and botnets.", "Disable telnet and use SSH instead; restrict the port with a firewall."},
	"ftp":           {core.Medium, "FTP service exposed", "FTP transmits credentials in clear text and often allows anonymous access.", "Replace FTP with SFTP/FTPS, disable anonymous login and restrict access by IP."},
	"redis":         {core.High, "Redis exposed", "Redis is often deployed without authentication; an exposed instance can leak data and be abused for remote code execution.", "Bind Redis to localhost or a private interface, enable requirepass/ACLs and firewall port 6379."},
	"mongodb":       {core.High, "MongoDB exposed", "An internet reachable MongoDB without authentication exposes all databases to reading and ransoming.", "Enable authentication, bind to private interfaces and firewall the port."},
	"elasticsearch": {core.High, "Elasticsearch exposed", "Exposed Elasticsearch nodes frequently allow unauthenticated reading and deleting of indices.", "Enable security features (authentication/TLS), bind to private interfaces and firewall ports 9200/9300."},
	"memcached":     {core.High, "Memcached exposed", "Exposed memcached leaks cached data and can be abused for amplification attacks.", "Bind memcached to localhost, disable UDP and firewall port 11211."},
	"mysql":         {core.Medium, "MySQL/MariaDB exposed", "Database servers should not be reachable from untrusted networks; exposure invites brute force and exploitation.", "Restrict the port to application hosts and require TLS and strong credentials."},
	"postgres":      {core.Medium, "PostgreSQL exposed", "Database servers should not be reachable from untrusted networks; exposure invites brute force and exploitation.", "Restrict listen_addresses/pg_hba.conf to trusted hosts and firewall port 5432."},
	"mssql":         {core.Medium, "Microsoft SQL Server exposed", "Database servers should not be reachable from untrusted networks; exposure invites brute force and exploitation.", "Restrict the port to application hosts and firewall ports 1433/1434."},
	"oracle":        {core.Medium, "Oracle listener exposed", "The Oracle TNS listener should not be reachable from untrusted networks.", "Restrict access to application hosts and firewall port 1521."},
	"cassandra":     {core.Medium, "Cassandra exposed", "Cassandra native transport should not be reachable from untrusted networks.", "Enable authentication and firewall port 9042."},
	"couchdb":       {core.High, "CouchDB exposed", "Exposed CouchDB instances are often in admin-party mode and allow full data access.", "Create admin users, bind to private interfaces and firewall port 5984."},
	"rdp":           {core.Medium, "Remote Desktop (RDP) exposed", "Exposed RDP is a prime target for brute force and has a history of critical vulnerabilities.", "Place RDP behind a VPN or gateway, enable NLA and restrict by IP."},
	"vnc":           {core.High, "VNC exposed", "VNC often uses weak or no authentication and weak encryption.", "Tunnel VNC over SSH/VPN, require strong passwords and firewall the port."},
	"smb":           {core.High, "SMB exposed", "Exposed SMB enables brute force, relay attacks and exploitation of wormable vulnerabilities.", "Block ports 139/445 at the perimeter and disable SMBv1."},
	"netbios-ssn":   {core.Medium, "NetBIOS session service exposed", "NetBIOS leaks host information and enables legacy attacks.", "Block port 139 at the perimeter."},
	"msrpc":         {core.Medium, "Microsoft RPC exposed", "MS-RPC endpoint mapper exposure leaks service information and increases attack surface.", "Block port 135 at the perimeter."},
	"docker":        {core.Critical, "Docker API exposed", "An unauthenticated Docker daemon API allows full control of the host.", "Do not expose the Docker socket over TCP without mutual TLS; firewall ports 2375/2376."},
	"etcd":          {core.High, "etcd exposed", "etcd stores cluster secrets and configuration; exposure can compromise a whole cluster.", "Require client certificates and firewall ports 2379/2380."},
	"kubelet":       {core.High, "Kubelet API exposed", "The kubelet API can allow command execution in pods when authentication is lax.", "Disable anonymous auth, enable authorization and firewall port 10250."},
	"zookeeper":     {core.Medium, "ZooKeeper exposed", "ZooKeeper typically has no authentication and stores coordination data.", "Firewall port 2181 and enable SASL authentication."},
	"rpcbind":       {core.Low, "RPC portmapper exposed", "rpcbind reveals RPC services and can be abused for amplification.", "Firewall port 111 or disable rpcbind."},
	"nfs":           {core.Medium, "NFS exposed", "NFS shares may be mountable by untrusted hosts.", "Restrict exports to specific hosts and firewall port 2049."},
	"rsync":         {core.Medium, "rsync daemon exposed", "rsync modules may allow anonymous read or write access.", "Require authentication for modules and firewall port 873."},
	"x11":           {core.High, "X11 server exposed", "An open X11 display allows keystroke capture and screen access.", "Disable TCP listening for X11 and firewall ports 6000+."},
	"jdwp":          {core.Critical, "Java Debug Wire Protocol exposed", "An exposed JDWP port allows remote code execution in the JVM.", "Never expose debug ports; remove -agentlib:jdwp options in production."},
	"ajp":           {core.Medium, "AJP connector exposed", "An exposed Apache JServ Protocol connector has been exploited (Ghostcat, CVE-2020-1938).", "Disable AJP or bind it to localhost and require a secret."},
	"snmp-smux":     {core.Low, "SNMP SMUX exposed", "SNMP related services leak system information.", "Firewall the port and use SNMPv3."},
	"finger":        {core.Medium, "Finger service exposed", "Finger discloses user account information.", "Disable the finger service."},
	"rlogin":        {core.High, "rlogin exposed", "r-services use host-based trust and clear text authentication.", "Disable r-services and use SSH."},
	"rsh":           {core.High, "rsh exposed", "r-services use host-based trust and clear text authentication.", "Disable r-services and use SSH."},
	"activemq":      {core.Medium, "ActiveMQ broker exposed", "Message brokers should not be reachable from untrusted networks (history of critical CVEs).", "Restrict access, patch and firewall port 61616."},
	"kafka":         {core.Medium, "Kafka broker exposed", "Kafka brokers are often unauthenticated.", "Enable SASL/TLS and firewall port 9092."},
	"amqp":          {core.Low, "AMQP broker exposed", "Message brokers should not be reachable from untrusted networks.", "Restrict access, change default guest credentials and firewall port 5672."},
	"mqtt":          {core.Low, "MQTT broker exposed", "MQTT brokers are frequently deployed without authentication.", "Enable authentication/TLS and firewall port 1883."},
	"kibana":        {core.Medium, "Kibana exposed", "Exposed Kibana often gives unauthenticated access to indexed data.", "Put Kibana behind authentication or a VPN."},
}

// assess returns the finding template for a service and whether it is risky.
// Reachability on private/loopback addresses lowers the severity by one level
// (floor Low) because the exposure is internal.
func assess(service string, private bool) (risk, bool) {
	r, ok := risky[service]
	if !ok {
		return risk{}, false
	}
	if private && r.sev > core.Low {
		r.sev--
	}
	return r, true
}
