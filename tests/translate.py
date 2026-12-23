"""CI only: has a real Firefox translate an English page to French through the filter."""
import json, sys, time, urllib.request

DRIVER, PAGE = "http://127.0.0.1:4444", "https://en.wikipedia.org/wiki/Cat"


def call(path, body=None, method=None):
    req = urllib.request.Request(DRIVER + path, None if body is None else json.dumps(body).encode(),
                                 {"Content-Type": "application/json"}, method=method)
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=100) as r:
            return json.load(r)["value"]
    except urllib.error.HTTPError as e:
        sys.exit("driver: " + e.read().decode()[:1500])


for _ in range(40):
    try:
        call("/status")
        break
    except OSError:
        time.sleep(0.5)
prefs = {"network.proxy.type": 1, "network.proxy.http": "127.0.0.1", "network.proxy.http_port": 3128,
         "network.proxy.ssl": "127.0.0.1", "network.proxy.ssl_port": 3128,
         "remote.prefs.recommended": False, "browser.translations.enable": True,
         "services.settings.server": "https://firefox.settings.services.mozilla.com/v1"}
s = "/session/" + call("/session", {"capabilities": {"alwaysMatch": {"pageLoadStrategy": "eager", "timeouts": {"script": 90000},
    "moz:firefoxOptions": {"args": ["-headless", "-remote-allow-system-access"], "prefs": prefs}}}})["sessionId"]
try:
    call(s + "/moz/context", {"context": "chrome"})
    call(s + "/execute/sync", {"args": [], "script": """
        const w = Services.wm.getMostRecentWindow('navigator:browser'); w.hgHosts = {};
        Services.obs.addObserver(c => { try { w.hgHosts[c.QueryInterface(Ci.nsIChannel).URI.host] = 1 } catch (e) {} },
                                 'http-on-modify-request');"""})
    call(s + "/moz/context", {"context": "content"})
    call(s + "/url", {"url": PAGE})
    text = lambda: call(s + "/execute/sync", {"args": [], "script":
        "return [...document.querySelectorAll('#mw-content-text p')].map(p => p.innerText).join(' ').slice(0, 1500)"})
    print("before:", text().strip()[:150])
    call(s + "/moz/context", {"context": "chrome"})
    print("version:", call(s + "/execute/sync", {"args": [], "script": "return Services.appinfo.version"}))
    print("start:", call(s + "/execute/async", {"args": [], "script": """
        const done = arguments[arguments.length - 1];
        (async () => {
          const b = Services.wm.getMostRecentWindow('navigator:browser').gBrowser.selectedBrowser;
          const actor = b.browsingContext.currentWindowGlobal.getActor('Translations');
          await actor.translate({ sourceLanguage: 'en', targetLanguage: 'fr' }, false);
          return 'asked';
        })().then(done, e => done('error: ' + e + ' ' + e.stack));"""}))
    call(s + "/moz/context", {"context": "content"})
    french, end = False, time.time() + 90
    while not french and time.time() < end:
        time.sleep(2)
        after = " " + text().lower() + " "
        french = sum(w in after for w in (" le ", " est ", " une ", " les ", " des ", " et ")) >= 5
    print("after:", after.strip()[:300])
    call(s + "/moz/context", {"context": "chrome"})
    print("hosts:", *call(s + "/execute/sync", {"args": [], "script":
        "return Object.keys(Services.wm.getMostRecentWindow('navigator:browser').hgHosts)"}))
finally:
    call(s, method="DELETE")
sys.exit(0 if french else "the page was not translated")
