package dsl

import (
	"strings"
	"testing"
	"time"
)

// OZ-004
func testVars() map[string]any {
	return map[string]any{
		"status_code":    200,
		"body":           "<html><title>Admin Panel</title> Apache/2.4.49 </html>",
		"header":         "Server: nginx/1.18.0\r\nContent-Type: text/html\r\n",
		"content_length": int64(52),
		"duration":       1500 * time.Millisecond,
		"host":           "example.com",
		"server":         "nginx/1.18.0",
		"flag":           true,
		"names":          []string{"a", "b", "c"},
		"{{x}}":          "unused",
		"x":              "val",
	}
}

func TestOZ004_DSLTable(t *testing.T) {
	cases := []struct {
		expr string
		want any
	}{
		{`1 + 2`, 3.0},
		{`10 - 4 * 2`, 2.0},
		{`(10 - 4) * 2`, 12.0},
		{`7 % 4`, 3.0},
		{`9 / 2`, 4.5},
		{`-5 + 2`, -3.0},
		{`0x10`, 16.0},
		{`1.5 * 2`, 3.0},
		{`"a" + "b"`, "ab"},
		{`"n=" + 5`, "n=5"},
		{`true`, true},
		{`false`, false},
		{`!true`, false},
		{`!(1 == 2)`, true},
		{`1 == 1`, true},
		{`1 != 1`, false},
		{`"a" == "a"`, true},
		{`"a" != "b"`, true},
		{`"200" == 200`, true},
		{`status_code == 200`, true},
		{`status_code != 404`, true},
		{`status_code < 300 && status_code >= 200`, true},
		{`status_code > 200`, false},
		{`status_code <= 200`, true},
		{`status_code == 404 || status_code == 200`, true},
		{`status_code == 404 || status_code == 500`, false},
		{`true && false || true`, true},
		{`false && undefined_var`, false}, // short circuit
		{`true || undefined_var`, true},
		{`contains(body, "Admin")`, true},
		{`contains(body, "admin")`, false},
		{`contains(to_lower(body), "admin")`, true},
		{`body contains "Panel"`, true},
		{`!(body contains "Nope")`, true},
		{`contains(names, "b")`, true},
		{`contains(names, "z")`, false},
		{`contains_all(body, "Admin", "Apache")`, true},
		{`contains_all(body, "Admin", "IIS")`, false},
		{`contains_any(body, "IIS", "Apache")`, true},
		{`contains_any(body, "IIS", "Tomcat")`, false},
		{`regex("Apache/[0-9.]+", body)`, true},
		{`regex("^nginx", server)`, true},
		{`regex("^apache", server)`, false},
		{`len("hello")`, 5.0},
		{`len(names)`, 3.0},
		{`len(body) > 10`, true},
		{`to_lower("ABC")`, "abc"},
		{`to_upper("abc")`, "ABC"},
		{`trim("xxhixx", "x")`, "hi"},
		{`trim_space("  hi \n")`, "hi"},
		{`trim_prefix("foobar", "foo")`, "bar"},
		{`trim_suffix("foobar", "bar")`, "foo"},
		{`starts_with("foobar", "foo")`, true},
		{`starts_with("foobar", "x", "fo")`, true},
		{`starts_with("foobar", "bar")`, false},
		{`ends_with("foobar", "bar")`, true},
		{`ends_with("foobar", "foo")`, false},
		{`replace("a-b-c", "-", "+")`, "a+b+c"},
		{`replace_regex("a1b22c", "[0-9]+", "#")`, "a#b#c"},
		{`base64("hello")`, "aGVsbG8="},
		{`base64_decode("aGVsbG8=")`, "hello"},
		{`base64_decode("aGVsbG8")`, "hello"},
		{`md5("a")`, "0cc175b9c0f1b6a831c399e269772661"},
		{`sha1("a")`, "86f7e437faa5a7fce15d1ddcb9eaeaea377667b8"},
		{`sha256("a")`, "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"},
		{`hex_encode("AB")`, "4142"},
		{`hex_decode("4142")`, "AB"},
		{`url_encode("a b&c")`, "a+b%26c"},
		{`url_decode("a%20b%26c")`, "a b&c"},
		{`concat("a", 1, true)`, "a1true"},
		{`join(",", split("a b c", " "))`, "a,b,c"},
		{`join("-", names)`, "a-b-c"},
		{`len(split("a,b,c,d", ","))`, 4.0},
		{`mmh3("hello")`, "613153351"},
		{`mmh3("foo")`, "-156908512"},
		{`mmh3("")`, "0"},
		{`mmh3(base64_py("x")) == mmh3("eA==\n")`, true},
		{`to_number("42") + 1`, 43.0},
		{`to_string(42) + "x"`, "42x"},
		{`substr("abcdef", 1, 3)`, "bc"},
		{`substr("abcdef", 4)`, "ef"},
		{`count("banana", "an")`, 2.0},
		{`compare_versions("1.2.3", ">= 1.2.0")`, true},
		{`compare_versions("1.2.3", "< 1.2.0")`, false},
		{`compare_versions("2.4.49", ">=2.4.49", "<=2.4.50")`, true},
		{`compare_versions("2.4.51", ">=2.4.49", "<=2.4.50")`, false},
		{`compare_versions("v1.10.0", "> 1.9.9")`, true},
		{`compare_versions("1.0.0-beta", "< 1.0.0")`, true},
		{`compare_versions("1.2", "== 1.2.0")`, true},
		{`compare_versions("3.0.0", ">= 1.0.0, < 3.0.0")`, false},
		{`compare_versions("3.0.0", "!= 3.0.1")`, true},
		{`duration > 1 && duration < 2`, true},
		{`content_length == 52`, true},
		{`flag`, true},
		{`flag && status_code == 200`, true},
		{`{{x}} == "val"`, true},
		{`contains(header, "nginx/1.18") && status_code == 200`, true},
		{`"b" > "a"`, true},
		{`'single' == "single"`, true},
		{`"tab\there" == "tab	here"`, true},
		{"`raw\\n` == \"raw\\\\n\"", true},
		{`regex("\d+", "abc123")`, true},
	}
	vars := testVars()
	if len(cases) < 60 {
		t.Fatalf("need >=60 cases, have %d", len(cases))
	}
	for _, c := range cases {
		got, err := Eval(c.expr, vars)
		if err != nil {
			t.Errorf("%s: unexpected error %v", c.expr, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s = %#v, want %#v", c.expr, got, c.want)
		}
	}
}

func TestOZ004_DSLErrors(t *testing.T) {
	cases := []struct{ expr, frag string }{
		{``, "empty"},
		{`1 +`, "unexpected end"},
		{`(1 + 2`, "expected ')'"},
		{`1 = 1`, "use '=='"},
		{`a & b`, "use \"&&\""},
		{`"abc`, "unterminated"},
		{`1 2`, "unexpected"},
		{`nofunc(1)`, "unknown function"},
		{`len()`, "takes 1 argument"},
		{`len(1, 2)`, "takes 1 argument"},
		{`contains("a")`, "takes 2"}, {`contains_all("a")`, "at least 2"},
		{`@`, "unexpected character"},
		{`1abc`, "after number"},
		{`{{ }}`, "invalid variable"},
		{`{{x`, "unterminated"},
		{`1 + (`, "unexpected end"},
		{`status_code == 200 &&`, "unexpected end"},
		{`"\xZZ"`, "invalid \\x"},
	}
	for _, c := range cases {
		_, err := Parse(c.expr)
		if err == nil {
			t.Errorf("%q: expected parse error", c.expr)
			continue
		}
		if !strings.Contains(err.Error(), c.frag) {
			t.Errorf("%q: error %q lacks %q", c.expr, err, c.frag)
		}
		if _, ok := err.(*Error); !ok {
			t.Errorf("%q: not *Error", c.expr)
		}
	}
	// positions
	_, err := Parse("1 +\n  @")
	e := err.(*Error)
	if e.Line != 2 || e.Col != 3 {
		t.Errorf("position = %d:%d, want 2:3 (%v)", e.Line, e.Col, err)
	}
}

func TestOZ004_DSLRuntimeErrors(t *testing.T) {
	vars := map[string]any{"n": 1, "s": "x"}
	for _, expr := range []string{
		`missing == 1`, `1 / 0`, `5 % 0`, `!1`, `-"a"`, `1 && true`, `true && 1`,
		`"a" - "b"`, `s < 1 && true`, `regex("(", "a")`, `base64_decode("!!!")`,
		`compare_versions("x.y", ">1")`, `to_number("abc")`, `split("a", "")`,
		`hex_decode("zz")`,
	} {
		if _, err := Eval(expr, vars); err == nil {
			t.Errorf("%q: expected runtime error", expr)
		}
	}
	if _, err := Eval(`n`, vars); err != nil {
		t.Fatal(err)
	}
	e, _ := Parse(`1 + 1`)
	if _, err := e.EvalBool(nil); err == nil {
		t.Error("EvalBool on number should fail")
	}
}

func TestOZ004_DSLVarsAndCache(t *testing.T) {
	e, err := ParseCached(`contains(body, x) && status_code == 200 && {{y}} == 1`)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(e.Vars(), ",")
	if got != "body,status_code,x,y" {
		t.Errorf("vars = %s", got)
	}
	e2, _ := ParseCached(`contains(body, x) && status_code == 200 && {{y}} == 1`)
	if e != e2 {
		t.Error("cache miss")
	}
	if e.Source() == "" {
		t.Error("source")
	}
}

func TestOZ004_DSLDeepNesting(t *testing.T) {
	_, err := Parse(strings.Repeat("(", 500) + "1" + strings.Repeat(")", 500))
	if err == nil || !strings.Contains(err.Error(), "deeply") {
		t.Errorf("want nesting error, got %v", err)
	}
}

func TestOZ004_Murmur3Vectors(t *testing.T) {
	vec := map[string]uint32{
		"":      0,
		"hello": 0x248bfa47,
		"The quick brown fox jumps over the lazy dog": 0x2e4ff723,
		"a":    0x3c2569b2,
		"ab":   0x9bbfd75f,
		"abc":  0xb3dd93fa,
		"abcd": 0x43ed676a,
	}
	for in, want := range vec {
		if got := Murmur3([]byte(in), 0); got != want {
			t.Errorf("murmur3(%q) = %#x want %#x", in, got, want)
		}
	}
}

func TestOZ004_JSONPath(t *testing.T) {
	body := []byte(`{"a":{"b":[{"c":"x"},{"c":"y"}],"n":3,"t":true,"z":null},"list":[1,2,3],"o":{"k":1}}`)
	cases := []struct {
		path string
		want string
	}{
		{`.a.n`, "3"},
		{`.a.t`, "true"},
		{`.a.b[0].c`, "x"},
		{`.a.b[1].c`, "y"},
		{`.a.b[].c`, "x,y"},
		{`.list[-1]`, "3"},
		{`.list[]`, "1,2,3"},
		{`.["a"].n`, "3"},
		{`.a.z`, ""},
		{`.nope`, ""},
		{`.o`, `{"k":1}`},
		{`.list[9]`, ""},
	}
	for _, c := range cases {
		got, err := ExtractJSON(body, c.path)
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
			continue
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%s = %v want %q", c.path, got, c.want)
		}
	}
	for _, bad := range []string{``, `a.b`, `.a..b`, `.a[`, `.a[x]`, `.a$`} {
		if _, err := ParseJSONPath(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
	if got, _ := ExtractJSON([]byte("not json"), ".a"); got != nil {
		t.Error("invalid json should give nil")
	}
}
