package main

import (
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The filter. It runs without privileges and only knows the list of approved sites.

//go:embed web/kid.html
var kidHTML string
var kidPage = template.Must(template.New("kid").Parse(kidHTML))

var googleRE = regexp.MustCompile(`^(www\.)?google(\.[a-z]{2,3}){1,2}$`)

func upstreamFor(host string) string {
	if googleRE.MatchString(host) {
		return "forcesafesearch.google.com"
	}
	if s, ok := safe[host]; ok {
		return s
	}
	return host
}

var notPublic = func() (out []netip.Prefix) {
	for _, p := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 198.18.0.0/15 198.51.100.0/24 " +
		"203.0.113.0/24 240.0.0.0/4 ::/96 64:ff9b:1::/48 100::/64 2001::/23 2001:db8::/32 2002::/16 3fff::/20") {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// public reports whether an address is on the internet, not on this PC or the home network.
func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if nat := netip.MustParsePrefix("64:ff9b::/96"); nat.Contains(ip) { // IPv4 seen through an IPv6-only network
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte(b[12:]))
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// Go tries IPv6 and IPv4 side by side, so a broken IPv6 connection costs a quarter of a second.
var internet = net.Dialer{
	Timeout: 10 * time.Second, FallbackDelay: 250 * time.Millisecond,
	Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !public(ap.Addr()) {
			return errors.New("not a public address")
		}
		return nil
	},
}

type proxy struct {
	dialer interface {
		DialContext(ctx context.Context, network, address string) (net.Conn, error)
	}
	plain *httputil.ReverseProxy

	mu     sync.Mutex
	allow  allowList
	stamp  time.Time
	open   map[net.Conn]string // connections to sites, and the site
	seen   map[string]seenSite
	dirty  bool
	visits []visit
	logged map[visit]int64 // last time a site was logged
}

func newProxy() *proxy {
	p := &proxy{dialer: &internet, open: map[net.Conn]string{}, logged: map[visit]int64{}}
	p.allow.Paused = true
	p.seen, _ = readJSON[map[string]seenSite](seenFile())
	if p.seen == nil {
		p.seen = map[string]seenSite{}
	}
	quiet := log.New(io.Discard, "", 0)
	p.plain = &httputil.ReverseProxy{
		Rewrite:  func(r *httputil.ProxyRequest) { r.Out.Host = r.In.URL.Host },
		ErrorLog: quiet, FlushInterval: -1,
		Transport: &http.Transport{DialContext: p.dial, DisableKeepAlives: true, DisableCompression: true},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			p.page(w, http.StatusBadGateway, "That site could not be reached.")
		},
	}
	return p
}

// reload picks up changes to the approved list, and cuts connections that are no longer allowed.
func (p *proxy) reload() {
	info, err := os.Stat(allowFile())
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.allow.OpenUntil != 0 && now().Unix() >= p.allow.OpenUntil {
		p.allow.OpenUntil = 0
		p.cutLocked()
	}
	if err == nil && info.ModTime().Equal(p.stamp) {
		return
	}
	p.stamp = time.Time{}
	allow, readErr := readJSON[allowList](allowFile())
	if readErr != nil {
		allow = allowList{Paused: true}
	} else if err == nil {
		p.stamp = info.ModTime()
	}
	p.allow = allow
	p.cutLocked()
}

// cutLocked closes connections to sites that are no longer allowed.
func (p *proxy) cutLocked() {
	for c, host := range p.open {
		if !p.okLocked(host) {
			c.Close()
			delete(p.open, c)
		}
	}
}

func (p *proxy) okLocked(host string) bool {
	return !p.allow.Paused && (matches(host, p.allow.Rules) || p.openLocked() && validHost(host))
}

func (p *proxy) openLocked() bool { return now().Unix() < p.allow.OpenUntil }

func (p *proxy) ok(host string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.okLocked(host)
}

// note adds a blocked or requested site to the list the panel shows.
func (p *proxy) note(host string, asked bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !validHost(host) || (!asked && matches(host, noise)) {
		return
	}
	e := p.seen[host]
	e.N++
	e.T = now().Unix()
	if asked {
		e.Asked = e.T
	}
	p.seen[host] = e
	p.dirty = true
	if len(p.seen) > 200 { // forget the oldest, requests last
		hosts := slices.SortedFunc(maps.Keys(p.seen), func(a, b string) int {
			x, y := p.seen[a], p.seen[b]
			if (x.Asked > 0) != (y.Asked > 0) {
				if y.Asked > 0 {
					return -1
				}
				return 1
			}
			return int(x.T - y.T)
		})
		for _, h := range hosts[:50] {
			delete(p.seen, h)
		}
	}
}

// log remembers a visit, at most once per site every 5 minutes.
func (p *proxy) log(host string, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t, key := now().Unix(), visit{ok: ok, host: host}
	if !validHost(host) || (!ok && matches(host, noise)) || t-p.logged[key] < 300 {
		return
	}
	if len(p.logged) > 2000 {
		maps.DeleteFunc(p.logged, func(_ visit, at int64) bool { return t-at >= 300 })
	}
	p.logged[key] = t
	p.visits = append(p.visits, visit{t, ok, host})
}

func (p *proxy) blocked(host string) {
	p.mu.Lock()
	paused := p.allow.Paused
	p.mu.Unlock()
	if !paused {
		p.note(host, false)
		p.log(host, false)
	}
}

func (p *proxy) housekeeping() {
	var saved, pruned time.Time
	for ; ; time.Sleep(time.Second) {
		p.reload()
		p.mu.Lock()
		visits := p.visits
		p.visits = nil
		var seen map[string]seenSite
		if p.dirty && time.Since(saved) >= 5*time.Second {
			seen, p.dirty, saved = maps.Clone(p.seen), false, time.Now()
		}
		p.mu.Unlock()
		var err error
		if seen != nil {
			err = writeJSON(seenFile(), seen, 0o644)
		}
		if today := now(); today.Format(time.DateOnly) != pruned.Format(time.DateOnly) {
			pruneLog(today)
			pruned = today
		}
		if len(visits) > 0 {
			err = errors.Join(err, writeLog(visits, now()))
		}
		if err != nil { // a full disk must not take the filter down
			fmt.Fprintln(os.Stderr, "could not save:", err)
		}
	}
}

// siteConn forgets itself when it is closed.
type siteConn struct {
	net.Conn
	p *proxy
}

func (c *siteConn) Close() error {
	c.p.forget(c.Conn)
	return c.Conn.Close()
}

func (p *proxy) forget(c net.Conn) {
	p.mu.Lock()
	delete(p.open, c)
	p.mu.Unlock()
}

func (p *proxy) dialRaw(ctx context.Context, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	host = strings.ToLower(strings.TrimRight(host, "."))
	c, err := p.dialer.DialContext(ctx, "tcp", net.JoinHostPort(upstreamFor(host), port))
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.okLocked(host) { // the parent may have said no in the meantime
		c.Close()
		return nil, errors.New("no longer approved")
	}
	p.open[c] = host
	return c, nil
}

func (p *proxy) dial(ctx context.Context, _, address string) (net.Conn, error) {
	c, err := p.dialRaw(ctx, address)
	if err != nil {
		return nil, err
	}
	return &siteConn{c, p}, nil
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	connect := r.Method == http.MethodConnect
	if !connect && !r.URL.IsAbs() {
		p.askPage(w, r)
		return
	}
	host, port := strings.ToLower(strings.TrimRight(r.URL.Hostname(), ".")), r.URL.Port()
	p.reload()
	var allowed bool
	if connect {
		allowed = port == "443"
	} else {
		allowed = r.URL.Scheme == "http" && (port == "" || port == "80")
	}
	if !allowed || !p.ok(host) {
		if !p.ok(host) {
			p.blocked(host)
		}
		p.page(w, http.StatusForbidden, host+" is not on the approved list.")
		return
	}
	p.log(host, true)
	if connect {
		p.tunnel(w, r, host)
	} else {
		p.plain.ServeHTTP(w, r)
	}
}

func (p *proxy) tunnel(w http.ResponseWriter, r *http.Request, host string) {
	up, err := p.dialRaw(r.Context(), net.JoinHostPort(host, "443"))
	if err != nil {
		p.page(w, http.StatusBadGateway, "That site could not be reached.")
		return
	}
	defer p.forget(up)
	defer up.Close()
	client, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	// Shared servers host many sites: hold the connection to the name that was approved.
	hello, name, err := readHello(buf.Reader)
	if err != nil {
		return
	}
	if name != host {
		if !p.ok(name) {
			p.blocked(name)
		}
		return
	}
	if n := buf.Reader.Buffered(); n > 0 {
		rest, _ := buf.Reader.Peek(n)
		hello = append(hello, rest...)
	}
	client.SetDeadline(time.Time{})
	if _, err := up.Write(hello); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	pass := func(to, from net.Conn) {
		io.Copy(to, from) // on Linux the kernel moves the data by itself
		if c, ok := to.(*net.TCPConn); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}
	go pass(up, client)
	go pass(client, up)
	<-done
	select { // once one side is finished, do not keep the other open for ever
	case <-done:
	case <-time.After(time.Minute):
	}
}

// readHello reads the start of a TLS connection. It returns the raw bytes and the site name in them.
// Go's own TLS code does the parsing: it is handed a connection that records and cannot answer.
func readHello(r io.Reader) (raw []byte, name string, err error) {
	var record bytes.Buffer
	got := errors.New("got it")
	err = tls.Server(listenOnly{io.TeeReader(r, &record)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			name = strings.ToLower(h.ServerName)
			return nil, got
		},
	}).Handshake()
	if !errors.Is(err, got) {
		return nil, "", err
	}
	return record.Bytes(), name, nil
}

type listenOnly struct{ io.Reader }

func (listenOnly) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (listenOnly) Close() error                     { return nil }
func (listenOnly) LocalAddr() net.Addr              { return nil }
func (listenOnly) RemoteAddr() net.Addr             { return nil }
func (listenOnly) SetDeadline(time.Time) error      { return nil }
func (listenOnly) SetReadDeadline(time.Time) error  { return nil }
func (listenOnly) SetWriteDeadline(time.Time) error { return nil }

// askPage is what the limited user sees at http://127.0.0.1:3128/
func (p *proxy) askPage(w http.ResponseWriter, r *http.Request) {
	msg := ""
	from := r.Header.Get("Sec-Fetch-Site")
	if r.Method == http.MethodPost && r.URL.Path == "/ask" && (from == "" || from == "same-origin") {
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		host, err := cleanHost(r.PostFormValue("host"))
		if err == nil {
			p.note(host, true)
			msg = "Request sent."
		} else {
			msg = err.Error()
		}
	}
	p.page(w, http.StatusOK, msg)
}

func (p *proxy) page(w http.ResponseWriter, code int, msg string) {
	type row struct {
		Host  string
		Asked bool
	}
	var data struct {
		Msg    string
		Paused bool
		Open   string
		Rows   []row
		Yes    []string // asked for, and approved since
	}
	p.mu.Lock()
	data.Msg, data.Paused = msg, p.allow.Paused
	if p.openLocked() {
		data.Open = time.Unix(p.allow.OpenUntil, 0).Format("15:04")
	}
	for _, h := range slices.SortedFunc(maps.Keys(p.seen), func(a, b string) int { return int(p.seen[b].T - p.seen[a].T) }) {
		if matches(h, p.allow.Rules) {
			if len(data.Yes) < 8 && p.seen[h].Asked > 0 {
				data.Yes = append(data.Yes, h)
			}
		} else if len(data.Rows) < 8 {
			data.Rows = append(data.Rows, row{h, p.seen[h].Asked > 0})
		}
	}
	p.mu.Unlock()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Connection", "close")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	w.WriteHeader(code)
	kidPage.Execute(w, data)
}

func (p *proxy) server() *http.Server {
	return &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: time.Minute,
		MaxHeaderBytes: 64 << 10, ErrorLog: log.New(io.Discard, "", 0)}
}

func runProxy() error {
	p := newProxy()
	p.reload()
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort))
	if err != nil {
		return err
	}
	go p.housekeeping()
	return p.server().Serve(l)
}
