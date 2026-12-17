package ports

// OZ-007: port spec parsing and port/service tables.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

var top100 = []int{
	7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
	139, 143, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 636,
	646, 873, 990, 993, 995, 1025, 1026, 1027, 1433, 1521, 1720, 1723, 1755, 1883, 1900, 2000, 2049, 2181, 2375, 2376,
	3000, 3128, 3306, 3389, 4443, 4848, 5000, 5060, 5432, 5601, 5631, 5672, 5900, 5984, 5985, 5986, 6000, 6379, 6443, 7001,
	7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9042, 9090, 9092, 9100, 9200, 9300, 10000, 11211, 27017, 50000, 49152,
}

// extraCommon are well-known high ports added to the top1000 list.
var extraCommon = []int{
	1080, 1194, 1344, 1352, 1434, 1604, 1701, 2082, 2083, 2086, 2087, 2095, 2096, 2222, 2301, 2379, 2380, 2483, 2484,
	3000, 3001, 3260, 3690, 4000, 4040, 4369, 4444, 4500, 4567, 4730, 4786, 5001, 5002, 5038, 5222, 5269, 5353, 5555, 5601,
	5671, 5683, 5800, 5901, 5938, 6001, 6066, 6379, 6380, 6667, 6881, 7000, 7002, 7071, 7077, 7080, 7180, 7443, 7474, 7547,
	7777, 8001, 8002, 8010, 8020, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090, 8091, 8118, 8140, 8161, 8180, 8181,
	8200, 8300, 8333, 8444, 8500, 8545, 8600, 8800, 8834, 8880, 8983, 9001, 9002, 9043, 9060, 9080, 9091, 9093, 9094, 9160,
	9201, 9418, 9443, 9800, 9981, 9999, 10001, 10250, 10255, 10443, 11300, 15672, 16992, 17000, 20000, 22222, 25565, 27018,
	28017, 30000, 32400, 32768, 37777, 44818, 47808, 49153, 49154, 49155, 50070, 55553, 61616,
}

var top1000 []int

func init() {
	set := map[int]struct{}{}
	for _, p := range top100 {
		set[p] = struct{}{}
	}
	for _, p := range extraCommon {
		set[p] = struct{}{}
	}
	for p := 1; len(set) < 1000 && p <= 65535; p++ {
		set[p] = struct{}{}
	}
	for p := range set {
		top1000 = append(top1000, p)
	}
	sort.Ints(top1000)
}

// Top100 returns a copy of the top100 port list.
func Top100() []int { return append([]int(nil), top100...) }

// Top1000 returns a copy of the top1000 port list (top100 + common high ports,
// filled with the lowest port numbers up to 1000 entries).
func Top1000() []int { return append([]int(nil), top1000...) }

// ParsePorts parses a port spec: "top100", "top1000", "all", "1-1024",
// "22,80,443" or any comma separated mix. The result is sorted and deduplicated.
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty port spec")
	}
	set := map[int]struct{}{}
	add := func(p int) { set[p] = struct{}{} }
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.ToLower(strings.TrimSpace(tok))
		switch {
		case tok == "":
			return nil, fmt.Errorf("invalid port spec %q: empty element", spec)
		case tok == "top100":
			for _, p := range top100 {
				add(p)
			}
		case tok == "top1000":
			for _, p := range top1000 {
				add(p)
			}
		case tok == "all" || tok == "-":
			for p := 1; p <= 65535; p++ {
				add(p)
			}
		case strings.Contains(tok, "-"):
			a, b, _ := strings.Cut(tok, "-")
			lo, err1 := strconv.Atoi(strings.TrimSpace(a))
			hi, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid port range %q", tok)
			}
			for p := lo; p <= hi; p++ {
				add(p)
			}
		default:
			p, err := strconv.Atoi(tok)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", tok)
			}
			add(p)
		}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// portService maps well-known ports to a service guess.
var portService = map[int]string{
	7: "echo", 9: "discard", 13: "daytime", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 26: "smtp", 37: "time", 53: "dns",
	79: "finger", 80: "http", 81: "http", 88: "kerberos", 106: "pop3pw", 110: "pop3", 111: "rpcbind", 113: "ident", 119: "nntp",
	135: "msrpc", 139: "netbios-ssn", 143: "imap", 179: "bgp", 199: "snmp-smux", 389: "ldap", 427: "svrloc", 443: "https",
	444: "https", 445: "smb", 465: "smtps", 513: "rlogin", 514: "rsh", 515: "printer", 543: "klogin", 544: "kshell", 548: "afp",
	554: "rtsp", 587: "smtp", 631: "ipp", 636: "ldaps", 873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks",
	1194: "openvpn", 1433: "mssql", 1434: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 1900: "upnp", 2049: "nfs",
	2181: "zookeeper", 2222: "ssh", 2375: "docker", 2376: "docker-tls", 2379: "etcd", 2380: "etcd", 3000: "http", 3128: "squid",
	3260: "iscsi", 3306: "mysql", 3389: "rdp", 3690: "svn", 4369: "epmd", 4443: "https", 4444: "http", 4848: "http", 5000: "http",
	5060: "sip", 5222: "xmpp", 5432: "postgres", 5601: "kibana", 5671: "amqps", 5672: "amqp", 5900: "vnc", 5901: "vnc",
	5984: "couchdb", 5985: "winrm", 5986: "winrm", 6000: "x11", 6379: "redis", 6443: "kubernetes-api", 6667: "irc", 7001: "http",
	7070: "http", 8000: "http", 8008: "http", 8009: "ajp", 8080: "http", 8081: "http", 8082: "http", 8086: "http", 8088: "http",
	8090: "http", 8161: "http", 8443: "https", 8500: "http", 8888: "http", 9000: "http", 9042: "cassandra", 9090: "http",
	9092: "kafka", 9100: "jetdirect", 9200: "elasticsearch", 9300: "elasticsearch", 9418: "git", 10000: "http", 10250: "kubelet",
	11211: "memcached", 15672: "http", 25565: "minecraft", 27017: "mongodb", 27018: "mongodb", 28017: "mongodb", 50000: "http",
	50070: "http", 61616: "activemq",
}

// ServiceForPort returns the port-table service guess ("" if unknown).
func ServiceForPort(port int) string { return portService[port] }

func isHTTPPort(port int) bool { return portService[port] == "http" }
