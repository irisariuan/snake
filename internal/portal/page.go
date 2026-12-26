package portal

import (
	"html/template"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// systemOf guesses the device's operating system from its User-Agent, to
// put its steps first. Every system's steps stay on the page.
func systemOf(ua string) string {
	u := strings.ToLower(ua)
	switch {
	case strings.Contains(u, "iphone"), strings.Contains(u, "ipad"), strings.Contains(u, "ipod"):
		return "ios"
	// The sign-in window of iOS and macOS identifies as CaptiveNetworkSupport.
	case strings.Contains(u, "captivenetworksupport"), strings.Contains(u, "mac os x"), strings.Contains(u, "macintosh"):
		return "mac"
	case strings.Contains(u, "android"):
		return "android"
	case strings.Contains(u, "windows"):
		return "windows"
	case strings.Contains(u, "linux"), strings.Contains(u, "x11"), strings.Contains(u, "cros"):
		return "linux"
	}
	return ""
}

type step struct {
	ID, Title, File, Label string
	Text                   string
}

var steps = []step{
	{"ios", "iPhone, iPad", "/ca.mobileconfig", "Download the profile",
		"If this window does not offer the download, open the address below in Safari. Then: Settings → Profile Downloaded → Install. Then Settings → General → About → Certificate Trust Settings, and turn on full trust for it."},
	{"mac", "Mac", "/ca.crt", "Download the certificate",
		"If this window does not offer the download, open the address below in Safari. Open the file (Keychain Access), add it to the System keychain, open it there and set \"When using this certificate\" to Always Trust. Firefox reads the system's certificates only when it starts: quit it and open it again."},
	{"android", "Android", "/ca.crt", "Download the certificate",
		"Then: Settings → Security → Encryption & credentials → Install a certificate → CA certificate, and pick the downloaded file (the path differs by maker). Chrome then accepts it; most other apps keep to the built-in authorities and are passed through untouched. For Firefox: in its Settings → About Firefox, tap the logo five times, go back, open Secret Settings, turn on \"Use third party CA certificates\" and restart Firefox."},
	{"windows", "Windows", "/ca.cer", "Download the certificate",
		"Open the file → Install Certificate → Local Machine → \"Trusted Root Certification Authorities\". Firefox reads the system's certificates only when it starts: quit it and open it again."},
	{"linux", "Linux", "/ca.crt", "Download the certificate",
		"Debian/Ubuntu: copy the file to /usr/local/share/ca-certificates/ and run update-ca-certificates. Fedora: copy it to /etc/pki/ca-trust/source/anchors/ and run update-ca-trust. Browsers keep their own lists: import it under their certificate settings (Authorities)."},
}

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>This network inspects HTTPS</title>
<style>
body{font:16px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;background:#f4f5f7;color:#1c1e21}
main{max-width:34rem;margin:0 auto;padding:1rem}
h1{font-size:1.25rem;margin:.5rem 0}
section,details{background:#fff;border:1px solid #d9dce1;border-radius:8px;padding:.75rem .9rem;margin:.75rem 0}
summary{font-weight:600;cursor:pointer}
a.btn,button{display:inline-block;font:inherit;padding:.55rem .9rem;border-radius:6px;border:1px solid #1a56db;background:#1a56db;color:#fff;text-decoration:none;margin:.4rem .4rem .2rem 0;cursor:pointer}
button.plain{background:#fff;color:#1c1e21;border-color:#9aa0a8}
code{word-break:break-all;font-size:.85em}
.small{font-size:.85rem;color:#4b5158}
#ok{display:none;border-color:#1a7f37;background:#e9f7ec}
@media (prefers-color-scheme:dark){body{background:#16181b;color:#e6e8eb}section,details{background:#1f2226;border-color:#3a3f45}.small{color:#aab0b7}button.plain{background:#1f2226;color:#e6e8eb}#ok{background:#17321f}}
</style></head><body><main>
<h1>This network inspects HTTPS</h1>
<section id="ok"><b>This device trusts the router's certificate.</b> Nothing else to do; this window will not come back.</section>
<section id="intro">
<p>The router of this network opens the HTTPS connections to the sites its owner listed, and connects to them again on your behalf. That only works on a device that trusts the router's certificate. Install it only if this is your router: whoever holds the router can read those connections.</p>
{{if .Required}}<p><b>This network requires the certificate.</b> Until this device trusts it, only this page and local addresses are reachable from here: there is no internet access.</p>{{else}}<p class="small">Without the certificate the internet still works: such a connection fails once and is then left alone.</p>{{end}}
{{if not .CA}}<p><b>The router has no certificate yet.</b> Turn the experiment on in the router's Snake page first.</p>{{end}}
</section>
{{if .CA}}
{{range .Steps}}<details id="os-{{.ID}}"{{if eq .ID $.System}} open{{end}}>
<summary>{{.Title}}</summary>
<a class="btn" href="{{.File}}">{{.Label}}</a>
<p class="small">{{.Text}}</p>
</details>{{end}}
<section>
<div class="small">Address of this page, for a normal browser:</div>
<code id="addr">http://{{.Own}}/</code>
<div class="small" style="margin-top:.5rem">SHA-256 fingerprint of the certificate; compare it with what the device shows:</div>
<code id="fp">{{.Fingerprint}}</code>
</section>
{{end}}
<section id="actions">
{{if .CA}}<button id="check" type="button">I installed it: check</button>{{end}}
{{if not .Required}}<button id="skip" class="plain" type="button">Not now</button>{{end}}
<div id="msg" class="small"></div>
</section>
</main>
<script>
(function(){
var check="https://{{.Check}}/enrolled", msg=document.getElementById("msg");
function done(){document.getElementById("ok").style.display="block";document.getElementById("intro").style.display="none";document.getElementById("actions").style.display="none";}
function probe(loud){
  if(!window.fetch)return;
  fetch(check,{cache:"no-store"}).then(function(r){return r.json();}).then(function(j){if(j&&j.enrolled)done();})
  .catch(function(){if(loud)msg.textContent="Not yet: this browser does not trust the certificate. On iPhone and iPad, full trust has to be switched on as well.";});
}
var c=document.getElementById("check");
if(c){c.onclick=function(){msg.textContent="Checking…";probe(true);};probe(false);setInterval(function(){if(!document.hidden)probe(false);},5000);}
var sk=document.getElementById("skip");if(sk)sk.onclick=function(){
  fetch("/skip",{method:"POST"}).then(function(){msg.textContent="This window stays away for 24 hours. You can close it. The address above opens this page again.";})
  .catch(function(){msg.textContent="That did not work. Try again.";});
};
})();
</script>
</body></html>
`))

type pageData struct {
	CA          bool
	Required    bool // the network requires the certificate: no "Not now"
	System      string
	Steps       []step
	Own, Check  string
	Fingerprint string
}

func (s *Server) page(w http.ResponseWriter, r *http.Request, port int) {
	d := pageData{System: systemOf(r.UserAgent()), Own: s.origin(r, port), Required: s.strict(clientAddr(r)),
		Check: net.JoinHostPort(localHost(r), strconv.Itoa(port+1))}
	if ca := s.ca(); ca != nil {
		d.CA = true
		d.Fingerprint = ca.Info().Fingerprint
	}
	// The device's own system first.
	for _, st := range steps {
		if st.ID == d.System {
			d.Steps = append(d.Steps, st)
		}
	}
	for _, st := range steps {
		if st.ID != d.System {
			d.Steps = append(d.Steps, st)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Nothing but this page's own script and the trust check.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self' https://"+d.Check)
	w.Header().Set("X-Frame-Options", "DENY")
	_ = pageTmpl.Execute(w, d)
}
