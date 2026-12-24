package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCleanHost(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com", "https://www.Example.com/page?q=1": "example.com", " example.com. ": "example.com",
		"http://example.com:8080": "example.com", "école.fr": "xn--cole-9oa.fr", "http://me@example.com": "example.com",
		"": "", "com": "", "localhost": "", "127.0.0.1": "", "[::1]": "", "co.uk": "", "a b.com": "", "<b>.com": "",
	} {
		if got, err := cleanHost(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: got %q %v", in, got, err)
		}
	}
}

func TestMatches(t *testing.T) {
	for _, c := range []struct {
		host, rule string
		want       bool
	}{
		{"example.com", "example.com", true}, {"a.example.com", "example.com", true}, {"badexample.com", "example.com", false},
		{"example.com.evil.net", "example.com", false}, {"google.com", "=google.com", true}, {"sites.google.com", "=google.com", false},
	} {
		if matches(c.host, []string{c.rule}) != c.want {
			t.Error(c)
		}
	}
}

func TestSafeSearch(t *testing.T) {
	for host, want := range map[string]string{"www.google.co.uk": "forcesafesearch.google.com",
		"www.youtube.com": "restrict.youtube.com", "example.com": "example.com", "mygoogle.com": "mygoogle.com"} {
		if got := upstreamFor(host); got != want {
			t.Errorf("%s: %s", host, got)
		}
	}
}

func TestPublicAddresses(t *testing.T) {
	for ip, want := range map[string]bool{"1.1.1.1": true, "2606:4700::1111": true, "64:ff9b::101:101": true,
		"127.0.0.1": false, "192.168.1.1": false, "10.0.0.1": false, "169.254.1.1": false, "100.64.0.1": false, "0.0.0.0": false,
		"::1": false, "fe80::1": false, "fd00::1": false, "::ffff:127.0.0.1": false, "64:ff9b::7f00:1": false, "224.0.0.1": false} {
		if public(netip.MustParseAddr(ip)) != want {
			t.Errorf("%s should be %v", ip, want)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	if c, err := internet.DialContext(t.Context(), "tcp", l.Addr().String()); err == nil {
		c.Close()
		t.Error("the filter connected to this PC")
	}
}

// rig is a filter that allows example.com, with a stand-in for the internet that answers "reply".
type rig struct {
	*proxy
	t    *testing.T
	addr string
	site net.Listener
	mu   sync.Mutex
	got  bytes.Buffer
	busy sync.RWMutex // held for reading by every connection being handled
}

// wait returns when every connection has been dealt with.
func (r *rig) wait() {
	r.busy.Lock()
	defer r.busy.Unlock()
}

func (r *rig) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return new(net.Dialer).DialContext(ctx, "tcp", r.site.Addr().String())
}

func (r *rig) received() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.got.String()
}

func newRig(t *testing.T) *rig {
	newFake(t)
	must(t, writeJSON(allowFile(), allowList{Rules: []string{"example.com"}}, 0o644))
	r := &rig{proxy: newProxy(), t: t}
	r.dialer = r
	var err error
	r.site, err = net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { r.site.Close() })
	go func() {
		for {
			c, err := r.site.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 65536)
				for {
					n, err := c.Read(buf)
					r.mu.Lock()
					r.got.Write(buf[:n])
					r.mu.Unlock()
					if err != nil {
						return
					}
					io.WriteString(c, "reply")
				}
			}()
		}
	}()
	s := httptest.NewUnstartedServer(nil)
	s.Config = r.server()
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.busy.RLock()
		defer r.busy.RUnlock()
		r.proxy.ServeHTTP(w, req)
	})
	s.Start()
	t.Cleanup(func() { s.Close(); r.wait() })
	r.addr = s.Listener.Addr().String()
	return r
}

// connect opens a tunnel, sends the chunks, and returns the status and what came back.
func (r *rig) connect(target string, chunks ...[]byte) (int, string) {
	r.t.Helper()
	c, err := net.Dial("tcp", r.addr)
	must(r.t, err)
	defer r.wait()
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	must(r.t, err)
	if res.StatusCode != 200 {
		return res.StatusCode, ""
	}
	for _, b := range chunks {
		c.Write(b)
		time.Sleep(10 * time.Millisecond)
	}
	c.(*net.TCPConn).CloseWrite()
	back, _ := io.ReadAll(br)
	return 200, string(back)
}

// hello is a real start of a TLS connection, as a browser would send it.
func hello(name string) []byte {
	a, b := net.Pipe()
	go func() {
		tls.Client(a, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake()
	}()
	defer a.Close()
	head := make([]byte, 5)
	io.ReadFull(b, head)
	body := make([]byte, int(head[3])<<8|int(head[4]))
	io.ReadFull(b, body)
	return append(head, body...)
}

func TestTunnel(t *testing.T) {
	r := newRig(t)
	h := hello("example.com")
	if code, back := r.connect("example.com:443", h); code != 200 || back != "reply" || r.received() != string(h) {
		t.Errorf("%d %q, %d bytes of %d passed", code, back, len(r.received()), len(h))
	}
	if len(r.visits) != 1 || !r.visits[0].ok || r.visits[0].host != "example.com" {
		t.Errorf("%+v", r.visits)
	}
	r.connect("example.com:443", h)
	if len(r.visits) != 1 {
		t.Error("logged twice within 5 minutes")
	}
}

func TestTunnelWithSplitHandshake(t *testing.T) {
	r := newRig(t)
	h := hello("a.example.com")
	var recs []byte // the same handshake in two TLS records, the first arriving in two pieces
	for _, part := range [][]byte{h[5:55], h[55:]} {
		recs = append(append(recs, h[0], h[1], h[2], byte(len(part)>>8), byte(len(part))), part...)
	}
	if _, back := r.connect("a.example.com:443", recs[:20], recs[20:]); !strings.HasPrefix(back, "reply") || r.received() != string(recs) {
		t.Errorf("%q", back)
	}
}

func TestRefusals(t *testing.T) {
	r := newRig(t)
	for _, target := range []string{"blocked.net:443", "example.com:22", "example.com:80", "1.1.1.1:443", "[::1]:443"} {
		if code, _ := r.connect(target); code != 403 {
			t.Errorf("%s: %d", target, code)
		}
	}
	for name, data := range map[string][]byte{"other site": hello("other.net"), "no name": hello("1.2.3.4"),
		"not TLS": []byte("SSH-2.0-OpenSSH_9.9\r\n"), "broken TLS": []byte("\x16\x03\x01\x00\x04\x01\x00\x00\x00")} {
		if _, back := r.connect("example.com:443", data); back != "" {
			t.Errorf("%s got through: %q", name, back)
		}
	}
	if r.received() != "" {
		t.Errorf("the site received %q", r.received())
	}
	for _, h := range []string{"blocked.net", "other.net"} {
		if _, ok := r.seen[h]; !ok {
			t.Errorf("%s is not in the blocked list", h)
		}
	}
}

func TestPlainHTTP(t *testing.T) {
	r := newRig(t)
	c, err := net.Dial("tcp", r.addr)
	must(t, err)
	defer c.Close()
	// A second request for another site must be judged by itself, not ride along.
	io.WriteString(c, "POST http://example.com/x HTTP/1.1\r\nHost: blocked.net\r\nContent-Length: 2\r\nProxy-Authorization: a\r\n\r\nhi"+
		"GET http://blocked.net/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	time.Sleep(200 * time.Millisecond)
	got := r.received()
	if !strings.HasPrefix(got, "POST /x HTTP/1.1\r\nHost: example.com\r\n") || !strings.HasSuffix(got, "\r\n\r\nhi") ||
		strings.Contains(got, "blocked.net") || strings.Contains(got, "Proxy-Auth") {
		t.Errorf("the site received %q", got)
	}
}

func TestSayingNoCutsOpenConnections(t *testing.T) {
	r := newRig(t)
	c, err := net.Dial("tcp", r.addr)
	must(t, err)
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	br := bufio.NewReader(c)
	_, err = http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	must(t, err)
	c.Write(hello("example.com"))
	io.ReadFull(br, make([]byte, 5))
	must(t, writeJSON(allowFile(), allowList{Paused: true, Rules: []string{"example.com"}}, 0o644))
	r.reload()
	start := time.Now()
	c.(*net.TCPConn).CloseWrite()
	if _, err := br.ReadByte(); err != io.EOF || time.Since(start) > time.Second {
		t.Error("still open:", err)
	}
}

func TestEverySiteForAWhile(t *testing.T) {
	r := newRig(t)
	start := at("12:00")
	set := func(clock time.Time) {
		r.wait()
		r.mu.Lock()
		defer r.mu.Unlock()
		r.proxy.mu.Lock()
		defer r.proxy.mu.Unlock()
		now = func() time.Time { return clock }
	}
	must(t, act(action{Op: "open", Min: 30}))
	if code, back := r.connect("anything.net:443", hello("anything.net")); code != 200 || back != "reply" {
		t.Errorf("not open: %d %q", code, back)
	}
	for _, target := range []string{"1.1.1.1:443", "localhost:443", "anything.net:22"} {
		if code, _ := r.connect(target); code != 403 {
			t.Errorf("%s: %d", target, code)
		}
	}
	set(start.Add(30 * time.Minute)) // it ends by itself, even if the agent is not running
	if code, _ := r.connect("anything.net:443"); code != 403 {
		t.Error("still open after 30 minutes")
	}
	set(start)
	must(t, act(action{Op: "open", Min: 30}))
	must(t, act(action{Op: "pause", On: true}))
	if code, _ := r.connect("example.com:443"); code != 403 {
		t.Error("turning the internet off must win")
	}
	must(t, act(action{Op: "pause"}))
	if code, _ := r.connect("anything.net:443"); code != 403 {
		t.Error("turning it back on must not reopen every site")
	}
}

func TestAskPage(t *testing.T) {
	r := newRig(t)
	ask := func(host, from string) string {
		req, _ := http.NewRequest("POST", "http://"+r.addr+"/ask", strings.NewReader("host="+host))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", from)
		res, err := http.DefaultClient.Do(req)
		must(t, err)
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		r.wait()
		return string(b)
	}
	if !strings.Contains(ask("wanted.org", "same-origin"), "Request sent.") || r.seen["wanted.org"].Asked == 0 {
		t.Error("the request was lost")
	}
	must(t, act(action{Op: "allow", Host: "wanted.org"}))
	r.reload()
	if page := ask("other.org", "same-origin"); !strings.Contains(page, `<a href="https://wanted.org/">`) {
		t.Error("the approval is not shown")
	}
	ask("sneaky.org", "cross-site")
	if _, ok := r.seen["sneaky.org"]; ok {
		t.Error("another site could send requests")
	}
	if page := ask("%3Cb%3E", "same-origin"); strings.Contains(page, "<b>") || !strings.Contains(page, "not a valid") {
		t.Error("bad name accepted or shown raw")
	}
}

func TestBlockedListShowsWhatSitesNeed(t *testing.T) {
	r := newRig(t)
	for _, h := range []string{"fonts.googleapis.com", "ajax.googleapis.com", "safebrowsing.googleapis.com"} {
		r.note(h, false)
	}
	if _, ok := r.seen["safebrowsing.googleapis.com"]; ok || len(r.seen) != 2 {
		t.Errorf("%v", r.seen)
	}
}

func TestPanel(t *testing.T) {
	newFake(t)
	must(t, withStore(func(cfg *config, _ *state) error { cfg.Password = hashPassword("right-password", nil); return nil }))
	h := (&panel{tokens: map[string]time.Time{}}).handler()
	var cookie *http.Cookie
	call := func(method, path, body string, header bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if header {
			req.Header.Set("X-Homeguard", "1")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for _, path := range []string{"/api/state", "/api/log", "/api/apps"} {
		if w := call("GET", path, "", true); w.Code != 401 {
			t.Errorf("%s without signing in: %d", path, w.Code)
		}
	}
	if w := call("POST", "/api/act", `{"op":"lock","on":true}`, true); w.Code != 401 {
		t.Error("acted without signing in")
	}
	if w := call("POST", "/api/login", `{"password":"wrong"}`, true); w.Code != 401 {
		t.Error("wrong password:", w.Code)
	}
	w := call("POST", "/api/login", `{"password":"right-password"}`, true)
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatal(w.Code, w.Body)
	}
	cookie = w.Result().Cookies()[0]
	if w := call("POST", "/api/act", `{"op":"lock","on":true}`, false); w.Code != 403 {
		t.Error("another site could act:", w.Code)
	}
	// Exactly what the page sends: limits arrive as text.
	w = call("POST", "/api/act", `{"op":"hours","week":{"start":"10:00","end":"20:00","cap":"90"},"weekend":{"start":"10:00","end":"20:00","cap":0}}`, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"cap":90`) || !strings.Contains(w.Body.String(), `"seen":[]`) {
		t.Error(w.Code, w.Body)
	}
	if w := call("POST", "/api/act", `{"op":"allow","host":"nope"}`, true); w.Code != 400 || !strings.Contains(w.Body.String(), "not a valid website") {
		t.Error(w.Code, w.Body)
	}
	cookie = nil
	codes := []int{}
	for range 6 {
		codes = append(codes, call("POST", "/api/login", `{"password":"wrong"}`, true).Code)
	}
	if !slices.Equal(codes, []int{401, 401, 401, 401, 401, 429}) {
		t.Error("guessing is not slowed down:", codes)
	}
}
