package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"maps"
	"math"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"
)

// The control panel, on 127.0.0.1 only. Tailscale brings it to the parent's phone.

//go:embed web/panel.html
var panelHTML string

func hashPassword(pw string, salt []byte) string {
	if salt == nil {
		salt = make([]byte, 16)
		rand.Read(salt)
	}
	key, err := scrypt.Key([]byte(pw), salt, 1<<14, 8, 1, 64)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(salt) + "$" + base64.StdEncoding.EncodeToString(key)
}

func checkPassword(pw, stored string) bool {
	head, _, ok := strings.Cut(stored, "$")
	salt, err := base64.StdEncoding.DecodeString(head)
	return ok && err == nil && len(salt) > 0 &&
		subtle.ConstantTimeCompare([]byte(hashPassword(pw, salt)), []byte(stored)) == 1
}

type seenRow struct {
	Host  string `json:"host"`
	N     int    `json:"n"`
	T     int64  `json:"t"`
	Asked bool   `json:"asked"`
}

type bundleRow struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	On   bool   `json:"on"`
}

type view struct {
	User    string          `json:"user"`
	Paused  bool            `json:"paused"`
	Locked  bool            `json:"locked"`
	Left    int             `json:"left"`
	Why     string          `json:"why"`
	Used    int             `json:"used"`
	Week    hours           `json:"week"`
	Weekend hours           `json:"weekend"`
	Sites   []string        `json:"sites"`
	Seen    []seenRow       `json:"seen"`
	Bundles []bundleRow     `json:"bundles"`
	Online  bool            `json:"online"`
	Health  map[string]bool `json:"health"`
	Notify  string          `json:"notify"`
	Topic   string          `json:"topic"`
	Watch   *watching       `json:"watch"`
	Open    int             `json:"open"`  // minutes left with every site allowed
	Extra   bool            `json:"extra"` // extra time is running
	Clock   string          `json:"clock"`
}

func currentView() (v view, err error) {
	err = withStore(func(cfg *config, st *state) error {
		at := now()
		left, why := timeLeft(cfg, st, at)
		v = view{User: cfg.User, Paused: cfg.Paused, Locked: st.Locked, Left: int(max(0, math.Round(left))), Why: why,
			Used: int(math.Round(st.Used / 60)), Week: cfg.Week, Weekend: cfg.Weekend, Sites: append([]string{}, cfg.Sites...),
			Seen: []seenRow{}, Notify: cfg.Notify, Topic: cfg.Topic, Clock: at.Format("Mon 15:04")}
		v.Open = int(math.Ceil(max(0, st.OpenUntil-unix(at)) / 60))
		v.Extra = !st.Locked && st.Until > unix(at)
		slices.Sort(v.Sites)
		if v.Notify == "" {
			v.Notify = "off"
		}
		if st.WatchUntil > unix(at) {
			v.Watch = st.Watch
		}
		for _, b := range bundles {
			v.Bundles = append(v.Bundles, bundleRow{b.id, b.name, slices.Contains(cfg.Bundles, b.id)})
		}
		seen, _ := readJSON[map[string]seenSite](seenFile())
		rules := cfg.rules()
		for h, e := range seen {
			if validHost(h) && !matches(h, rules) && e.T > st.Dismissed[h] {
				v.Seen = append(v.Seen, seenRow{h, e.N, e.T, e.Asked > 0})
			}
		}
		slices.SortFunc(v.Seen, func(a, b seenRow) int {
			if a.Asked != b.Asked {
				if a.Asked {
					return -1
				}
				return 1
			}
			return int(b.T - a.T)
		})
		v.Seen = v.Seen[:min(len(v.Seen), 40)]
		return nil
	})
	if err != nil {
		return v, err
	}
	v.Online = anyActive(sessions(v.User))
	v.Health = map[string]bool{"Filter": run("", "systemctl", "is-active", "homeguard-proxy").ok, "Firewall": firewallOK()}
	return v, nil
}

// number accepts 30, "30" and "", as web forms send them.
type number int

func (n *number) UnmarshalJSON(data []byte) error {
	s := strings.Trim(string(data), `"`)
	if s == "" || s == "null" {
		*n = 0
		return nil
	}
	i, err := strconv.Atoi(s)
	*n = number(i)
	return err
}

type newHours struct {
	Start string `json:"start"`
	End   string `json:"end"`
	Cap   number `json:"cap"`
}

func (h newHours) check() (hours, error) {
	start, err1 := minutes(h.Start)
	end, err2 := minutes(h.End)
	if err := errors.Join(err1, err2); err != nil {
		return hours{}, userError("Times look like 09:00")
	}
	if start >= end {
		return hours{}, userError("The end time must be after the start time")
	}
	if h.Cap < 0 || h.Cap > 1440 {
		return hours{}, userError("The daily limit must be 0 to 1440 minutes")
	}
	return hours{h.Start, h.End, int(h.Cap)}, nil
}

type action struct {
	Op      string   `json:"op"`
	On      bool     `json:"on"`
	Min     number   `json:"min"`
	Host    string   `json:"host"`
	ID      string   `json:"id"`
	Mode    string   `json:"mode"`
	Text    string   `json:"text"`
	Quiet   bool     `json:"quiet"` // allow: do not tell the kid
	Week    newHours `json:"week"`
	Weekend newHours `json:"weekend"`
}

func act(a action) error {
	switch a.Op {
	case "watch":
		if a.On {
			return watchStart()
		}
		return watchStop()
	case "message", "logout", "poweroff", "testnotify":
		return a.once()
	}
	var after config
	opened := ""
	err := withStore(func(cfg *config, st *state) error {
		h, _ := cleanHost(a.Host)
		news := a.Op == "allow" && !a.Quiet && !matches(h, cfg.rules())
		if err := a.apply(cfg, st); err != nil {
			return err
		}
		if news {
			opened = h
		}
		after = *cfg
		return nil
	})
	if err != nil {
		return err
	}
	err = os.WriteFile(wakeFile(), []byte(now().String()), 0o600) // act now instead of at the next tick
	if opened != "" {
		tellApproved(&after, opened)
	}
	return err
}

// tellApproved shows the kid that a site was approved. The approval stands even if this fails; their
// "Ask for a website" page lists it too.
func tellApproved(cfg *config, host string) {
	if len(sessions(cfg.User)) == 0 {
		return
	}
	text := host + " is open now. Reload the page."
	if cfg.Paused {
		text = host + " will open when the internet is back on."
	}
	if r := cfg.asUser(text, `timeout 3 notify-send -- "Website approved" "$(cat)"`); !r.ok {
		fmt.Fprintln(os.Stderr, "approval notice failed:", r.err)
	}
}

// once does the things that happen right away and leave no setting behind.
func (a action) once() error {
	cfg, err := readJSON[config](configFile())
	if err != nil {
		return err
	}
	switch a.Op {
	case "testnotify":
		if cfg.Topic == "" || cfg.Notify == "" || cfg.Notify == "off" {
			return userError("Turn notifications on first")
		}
		if err := push(&cfg, "Test: notifications work."); err != nil {
			fmt.Fprintln(os.Stderr, "notification failed:", err)
			return userError("ntfy.sh did not accept the message. Try again in a minute")
		}
		return nil
	case "poweroff":
		if r := run("", "systemctl", "poweroff"); !r.ok {
			return errors.New(r.err)
		}
		return nil
	}
	if len(sessions(cfg.User)) == 0 {
		return userError("Nobody is logged in to that account")
	}
	if a.Op == "logout" {
		if r := run("", "loginctl", "terminate-user", cfg.User); !r.ok {
			return errors.New(r.err)
		}
		return nil
	}
	text := strings.TrimSpace(a.Text)
	if text == "" || len([]rune(text)) > 300 {
		return userError("Write a message of up to 300 characters")
	}
	// The text goes in through stdin, so nothing in it can be taken for a command.
	if r := cfg.asUser(html.EscapeString(text), `notify-send -u critical -- "Message from your parent" "$(cat)"`); !r.ok {
		fmt.Fprintln(os.Stderr, "message failed:", r.err)
		return userError("The message could not be shown")
	}
	return nil
}

func (a action) apply(cfg *config, st *state) (err error) {
	switch a.Op {
	case "pause":
		cfg.Paused = a.On
		st.OpenUntil = 0
	case "open": // every site, for a while
		if a.Min < 0 || a.Min > 240 {
			return userError("Between 1 and 240 minutes")
		}
		cfg.Paused, st.OpenUntil = false, 0
		if a.Min > 0 {
			st.OpenUntil = unix(now()) + float64(a.Min)*60
		}
	case "endbonus":
		st.Until = 0
	case "lock":
		st.Locked = a.On
		if a.On {
			st.Until, st.OpenUntil = 0, 0
		}
	case "bonus":
		if a.Min < 1 || a.Min > 240 {
			return userError("Between 1 and 240 minutes")
		}
		st.Locked = false
		left, _ := timeLeft(cfg, st, now())
		st.Until = unix(now()) + (max(0, left)+float64(a.Min))*60
	case "allow":
		h, err := cleanHost(a.Host)
		if err != nil {
			return err
		}
		if !slices.Contains(cfg.Sites, h) {
			cfg.Sites = append(cfg.Sites, h)
		}
	case "deny":
		cfg.Sites = slices.DeleteFunc(cfg.Sites, func(s string) bool { return s == a.Host })
	case "dismiss":
		if !validHost(a.Host) {
			return userError("That is not a valid website name")
		}
		if st.Dismissed == nil {
			st.Dismissed = map[string]int64{}
		}
		st.Dismissed[a.Host] = now().Unix()
		if n := len(st.Dismissed) - 300; n > 0 {
			oldest := slices.SortedFunc(maps.Keys(st.Dismissed), func(x, y string) int { return int(st.Dismissed[x] - st.Dismissed[y]) })
			for _, h := range oldest[:n] {
				delete(st.Dismissed, h)
			}
		}
	case "bundle":
		if !slices.ContainsFunc(bundles, func(b bundle) bool { return b.id == a.ID }) {
			return userError("Unknown bundle")
		}
		cfg.Bundles = slices.DeleteFunc(cfg.Bundles, func(b string) bool { return b == a.ID })
		if a.On {
			cfg.Bundles = append(cfg.Bundles, a.ID)
		}
	case "hours":
		week, err := a.Week.check()
		if err != nil {
			return err
		}
		weekend, err := a.Weekend.check()
		if err != nil {
			return err
		}
		cfg.Week, cfg.Weekend = week, weekend
	case "notify":
		if !slices.Contains([]string{"off", "plain", "names"}, a.Mode) {
			return userError("Unknown choice")
		}
		cfg.Notify = a.Mode
		if cfg.Topic == "" {
			secret := make([]byte, 12)
			rand.Read(secret)
			cfg.Topic = "homeguard-" + hex.EncodeToString(secret)
		}
	default:
		return userError("Unknown action")
	}
	return nil
}

type panel struct {
	mu      sync.Mutex
	tokens  map[string]time.Time
	fails   int
	blocked time.Time
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, code int, why string) {
	reply(w, code, map[string]string{"error": why})
}

func problem(w http.ResponseWriter, err error) {
	if msg, ok := errors.AsType[userError](err); ok {
		refuse(w, http.StatusBadRequest, string(msg))
		return
	}
	fmt.Fprintln(os.Stderr, "panel:", err)
	refuse(w, http.StatusInternalServerError, "Something went wrong on the computer")
}

func (p *panel) signedIn(r *http.Request) bool {
	c, err := r.Cookie("hg")
	if err != nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return now().Before(p.tokens[c.Value])
}

func (p *panel) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password string }
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		refuse(w, http.StatusBadRequest, "Bad request")
		return
	}
	p.mu.Lock() // held during the check, so guesses cannot run side by side
	code, why, token := p.tryLogin(in.Password)
	p.mu.Unlock()
	if token == "" {
		refuse(w, code, why)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "hg", Value: token, Path: "/", MaxAge: 30 * 86400, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: r.Header.Get("X-Forwarded-Proto") == "https"})
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *panel) tryLogin(pw string) (code int, why, token string) {
	if now().Before(p.blocked) {
		return http.StatusTooManyRequests, "Too many tries. Wait a minute.", ""
	}
	cfg, _ := readJSON[config](configFile())
	if len(pw) > 256 || !checkPassword(pw, cfg.Password) {
		if p.fails++; p.fails >= 5 {
			p.fails, p.blocked = 0, now().Add(time.Minute)
		}
		return http.StatusUnauthorized, "Wrong password", ""
	}
	p.fails = 0
	maps.DeleteFunc(p.tokens, func(_ string, end time.Time) bool { return now().After(end) })
	token = rand.Text()
	p.tokens[token] = now().AddDate(0, 0, 30)
	return http.StatusOK, "", token
}

func (p *panel) handler() http.Handler {
	mux := http.NewServeMux()
	private := func(route string, fn http.HandlerFunc) {
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			if !p.signedIn(r) {
				refuse(w, http.StatusUnauthorized, "Sign in")
				return
			}
			fn(w, r)
		})
	}
	showView := func(w http.ResponseWriter, _ *http.Request) {
		v, err := currentView()
		if err != nil {
			problem(w, err)
			return
		}
		reply(w, http.StatusOK, v)
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, panelHTML)
	})
	mux.HandleFunc("POST /api/login", p.login)
	private("GET /api/state", showView)
	private("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("hg"); err == nil {
			p.mu.Lock()
			delete(p.tokens, c.Value)
			p.mu.Unlock()
		}
		reply(w, http.StatusOK, map[string]bool{"ok": true})
	})
	private("POST /api/act", func(w http.ResponseWriter, r *http.Request) {
		var a action
		if json.NewDecoder(r.Body).Decode(&a) != nil {
			refuse(w, http.StatusBadRequest, "Bad request")
			return
		}
		if err := act(a); err != nil {
			problem(w, err)
			return
		}
		showView(w, r)
	})
	private("GET /api/log", func(w http.ResponseWriter, r *http.Request) {
		days, day := logDays(), r.URL.Query().Get("day")
		if day == "" && len(days) > 0 {
			day = days[0]
		}
		reply(w, http.StatusOK, map[string]any{"days": days, "day": day, "rows": readLog(day)})
	})
	private("GET /api/stats", func(w http.ResponseWriter, r *http.Request) {
		days, _ := strconv.Atoi(r.URL.Query().Get("days"))
		reply(w, http.StatusOK, buildStats(max(1, min(days, keepDays))))
	})
	private("GET /api/apps", func(w http.ResponseWriter, _ *http.Request) {
		cfg, err := readJSON[config](configFile())
		if err != nil {
			problem(w, err)
			return
		}
		u, uid, err := cfg.account()
		if err != nil {
			problem(w, err)
			return
		}
		reply(w, http.StatusOK, map[string][]string{"running": running(uid, u.HomeDir), "own": ownPrograms(u.HomeDir),
			"installed": installed()})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range map[string]string{"Cache-Control": "no-store", "X-Frame-Options": "DENY",
			"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
			"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'"} {
			w.Header().Set(k, v)
		}
		// A custom header cannot be sent cross-site without a CORS preflight, which we never allow.
		if r.Method != http.MethodGet && r.Header.Get("X-Homeguard") != "1" {
			refuse(w, http.StatusForbidden, "Forbidden")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		mux.ServeHTTP(w, r)
	})
}

func runAgent() error {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", panelPort))
	if err != nil {
		fmt.Fprintln(os.Stderr, "panel:", err) // the lock matters more than the panel
	}
	go notifier()
	go recorder()
	if err != nil {
		loop(tick, nil)
	}
	go loop(tick, nil)
	p := &panel{tokens: map[string]time.Time{}}
	s := &http.Server{Handler: p.handler(), ReadTimeout: 20 * time.Second, WriteTimeout: 2 * time.Minute,
		IdleTimeout: time.Minute, ErrorLog: log.New(io.Discard, "", 0)}
	return s.Serve(l)
}
