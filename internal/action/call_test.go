package action

import (
	"encoding/json"
	"strings"
	"testing"
)

const actions = `
actions:
  restart:
    params:
      host:    {enum: [web1, "web2:2222"]}
      service: {pattern: "[a-z]+|-all"}
    ssh: {to: "deploy@{host}", argv: [systemctl, restart, "{service}"], stdin: "in {service}"}
  install:
    params:
      packages: {type: array, items: {}, minItems: 1, maxItems: 2}
      flag:     {optional: true, pattern: "--[a-z-]+"}
      n:        {type: integer, optional: true, minimum: -5, maximum: 5}
      any:      {type: number, optional: true}
      level:    {type: integer, optional: true, enum: [0, 1]}
      root:     {optional: true, minLength: 2, maxLength: 4}
    ssh: {to: root@web1, argv: [apt-get, "{flag}", "{n}", "{any}", "{level}", "--root={root}", --, "{packages...}"]}
  script:
    params: {path: {}}
    ssh:
      to: root@web1
      argv: [read, "{path}"]
      script: |
        awk '{ print $1 }' "${2}" {path}
  pr:
    params:
      repo:  {}
      title: {optional: true}
      draft: {type: boolean, optional: true}
      n:     {type: number, optional: true}
      tags:  {type: array, items: {}, optional: true}
    http:
      url: "https://api.test/repos/a.{repo}/pulls?q={title}&x=1"
      header: {X-Title: "{title}"}
      json: {title: "{title}", head: "is {repo}", draft: "{draft}", n: "{n}", tags: "{tags}", list: [1, "{title}"]}
  form:
    params:
      port: {type: integer, enum: [80, 8080]}
      a:    {optional: true}
    http: {method: PUT, url: "http://127.0.0.1:{port}", form: {a: "{a}", b: "b {a}"}}
`

func TestCall(t *testing.T) {
	set := mustParse(t, actions)
	for _, c := range []struct {
		action, args string
		// want is what it does, and what it sends, or a part of the error, after "!".
		want string
	}{
		{"restart", `{"host":"web1","service":"nginx"}`, "deploy@web1 systemctl restart nginx|in nginx"},
		{"restart", `{"host":"web2:2222","service":"-all"}`, "deploy@web2:2222 systemctl restart -all|in -all"},
		{"restart", `{"host":"web3","service":"nginx"}`, `!host: it isn't one of ["web1","web2:2222"]`},
		{"restart", `{"host":["web1"],"service":"nginx"}`, "!not a string"},
		{"restart", `{"host":"web1"}`, "!service: missing"},
		{"restart", `{"host":"web1","service":null}`, "!service: missing"},
		{"restart", `{"host":"web1","service":"nginx","x":1}`, `!no parameter "x"`},
		// A pattern matches the whole argument, whatever is in it.
		{"restart", `{"host":"web1","service":"-allx"}`, "!doesn't match"},
		{"restart", `{"host":"web1","service":"nginx\n"}`, "!doesn't match"},
		{"restart", `{"host":"web1","service":"x; id"}`, "!doesn't match"},

		{"install", `{"packages":["a b","c'd"]}`, `root@web1 apt-get '--root=' -- 'a b' 'c'"'"'d'|`},
		{"install", `{"packages":["a"],"flag":"--yes","n":-3,"root":"/x"}`, "root@web1 apt-get --yes -3 '--root=/x' -- a|"},
		{"install", `{"packages":["-oDPkg::Pre-Invoke::=id"]}`, "!packages: it starts with -"},
		{"install", `{"packages":["a"],"any":-1}`, "!any: it starts with -"},
		{"install", `{"packages":["a"],"any":1.5,"level":0}`, "root@web1 apt-get 1.5 0 '--root=' -- a|"},
		{"install", `{"packages":["a"],"level":-0}`, "!level: -0"},
		{"install", `{"packages":[]}`, "!fewer than 1"},
		{"install", `{"packages":["a","b","c"]}`, "!more than 2"},
		{"install", `{"packages":["a",1]}`, "!item 1: not a string"},
		{"install", `{"packages":"a"}`, "!not a array"},
		{"install", `{"packages":[["a"]]}`, "!not a string"},
		{"install", `{"packages":[null]}`, "!not a string"},
		{"install", `{"packages":["a\u0000b"]}`, "!NUL"},
		{"install", `{"packages":["a"],"n":1.5}`, "!not an integer"},
		{"install", `{"packages":["a"],"n":1e300}`, "!not an integer"},
		{"install", `{"packages":["a"],"n":6}`, "!more than 5"},
		{"install", `{"packages":["a"],"n":-6}`, "!less than -5"},
		{"install", `{"packages":["a"],"n":"1"}`, "!not a integer"},
		{"install", `{"packages":["a"],"root":"é"}`, "!shorter than 2"},
		{"install", `{"packages":["a"],"root":"12345"}`, "!longer than 4"},

		{"script", `{"path":"/etc/x y"}`, "root@web1 <script sha256:85aa46ad> read '/etc/x y'|"},

		{"pr", `{"repo":"x"}`, `POST https://api.test/repos/a.x/pulls?q=&x=1|{"head":"is x","list":[1]}`},
		{"pr", `{"repo":"x/y z&","title":"a&x=2 é","draft":false,"n":1.5,"tags":["a"]}`,
			`POST https://api.test/repos/a.x%2Fy%20z%26/pulls?q=a%26x%3D2%20%C3%A9&x=1|{"draft":false,"head":"is x/y z\u0026","list":[1,"a\u0026x=2 é"],"n":1.5,"tags":["a"],"title":"a\u0026x=2 é"}`},
		{"pr", `{"repo":""}`, "!repo: empty"},
		// "a.{repo}" makes no dot segment, but a server may take the escaped slashes for slashes.
		{"pr", `{"repo":"x/../../admin"}`, "!no dot segments"},
		{"pr", `{"repo":"x\\..\\y"}`, "!no dot segments"},
		{"pr", `{"repo":"x","title":"a\r\nb: c"}`, "!header X-Title: a control character"},
		{"pr", `{"repo":"x","draft":"true"}`, "!not a boolean"},
		{"pr", `{"repo":"x","title":true}`, "!not a string"},

		{"form", `{"port":8080,"a":"1&b=2"}`, "PUT http://127.0.0.1:8080/|a=1%26b%3D2&b=b+1%26b%3D2"},
		{"form", `{"port":80}`, "PUT http://127.0.0.1:80/|b=b+"},
		{"form", `{"port":22}`, "!isn't one of [80,8080]"},
	} {
		var args map[string]any
		if err := json.Unmarshal([]byte(c.args), &args); err != nil {
			t.Fatal(err)
		}
		got, err := set[c.action].call(args)
		if want, ok := strings.CutPrefix(c.want, "!"); ok {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s %s: %v, want %s", c.action, c.args, err, want)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s %s: %v", c.action, c.args, err)
			continue
		}
		var sends string
		if got.ssh != nil {
			sends = got.ssh.stdin
		} else {
			sends = string(got.http.body)
		}
		if got.does+"|"+sends != c.want {
			t.Errorf("%s %s: %s|%s", c.action, c.args, got.does, sends)
		}
	}

	// A script is the operator's, as it is: "{path}" in it is no argument.
	c, err := set["script"].call(map[string]any{"path": "$(id)"})
	if want := `sh -c 'awk '"'"'{ print $1 }'"'"' "${2}" {path}` + "\n" + `' brig read '$(id)'`; err != nil || c.ssh.command != want {
		t.Errorf("%s, %v", c.ssh.command, err)
	}
}
