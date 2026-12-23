package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/idna"
)

const (
	panelPort = 8787
	proxyPort = 3128
	tickEvery = 10 * time.Second
	keepDays  = 20  // activity log
	graceSecs = 300 // between locking and ending the session
)

// Folders, and the outside world. Variables so that tests can replace them.
var (
	etcDir   = "/etc/homeguard"
	varDir   = "/var/lib/homeguard"
	proxyDir = "/var/lib/homeguard-proxy"
	now      = time.Now
	run      = runCommand
	lookup   = user.Lookup
)

func configFile() string { return filepath.Join(etcDir, "config.json") }
func allowFile() string  { return filepath.Join(etcDir, "allow.json") }
func stateFile() string  { return filepath.Join(varDir, "state.json") }
func seenFile() string   { return filepath.Join(proxyDir, "seen.json") }
func wakeFile() string   { return filepath.Join(varDir, "wake") }

// userError is safe to show to the person using the panel.
type userError string

func (e userError) Error() string { return string(e) }

type hours struct {
	Start string `json:"start"`
	End   string `json:"end"`
	Cap   int    `json:"cap"`
}

type config struct {
	User     string   `json:"user"`
	Password string   `json:"password"`
	Week     hours    `json:"week"`
	Weekend  hours    `json:"weekend"`
	Sites    []string `json:"sites"`
	Bundles  []string `json:"bundles"`
	Paused   bool     `json:"paused"`
	Notify   string   `json:"notify,omitempty"` // off, plain or names
	Topic    string   `json:"topic,omitempty"`
	Desktop  bool     `json:"desktop,omitempty"`
	Grace    *float64 `json:"grace,omitempty"` // seconds, instead of graceSecs
}

type watching struct {
	Address  string `json:"address,omitempty"`
	User     string `json:"user,omitempty"`
	Password string `json:"password"`
}

type state struct {
	Date        string           `json:"date"`
	Used        float64          `json:"used"` // seconds today
	Warned      []int            `json:"warned"`
	Locked      bool             `json:"locked"`
	Until       float64          `json:"until"`                // extra time ends
	OpenUntil   float64          `json:"open_until,omitempty"` // every site is allowed until then
	Expired     *bool            `json:"expired,omitempty"`
	LockedSince float64          `json:"locked_since,omitempty"`
	Dismissed   map[string]int64 `json:"dismissed,omitempty"`
	WatchUntil  float64          `json:"watch_until,omitempty"`
	Watch       *watching        `json:"watch,omitempty"`
}

type seenSite struct {
	N     int   `json:"n"`
	T     int64 `json:"t"`
	Asked int64 `json:"asked"`
}

type allowList struct {
	Paused    bool     `json:"paused"`
	Rules     []string `json:"rules"`
	OpenUntil int64    `json:"open_until,omitempty"`
}

func readJSON[T any](path string) (T, error) {
	var v T
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &v)
	}
	if err != nil {
		var zero T
		return zero, err
	}
	return v, nil
}

var tmpCount atomic.Int64

// writeJSON replaces a file in one step, so a crash never leaves half of it.
func writeJSON(path string, v any, mode os.FileMode) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.%d.tmp", path, os.Getpid(), tmpCount.Add(1))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func lockStore() (unlock func(), err error) {
	f, err := os.OpenFile(filepath.Join(varDir, "lock"), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// withStore gives exclusive access to config and state, across goroutines and the command line.
// Changes are saved unless fn fails.
func withStore(fn func(*config, *state) error) error {
	unlock, err := lockStore()
	if err != nil {
		return err
	}
	defer unlock()
	cfg, err := readJSON[config](configFile())
	if err != nil || cfg.User == "" {
		return errors.New("Homeguard is not configured. Run install.sh first.")
	}
	st, _ := readJSON[state](stateFile())
	cfgBefore, _ := json.Marshal(cfg)
	stBefore, _ := json.Marshal(st)
	if today := now().Format(time.DateOnly); st.Date != today {
		st.Date, st.Used, st.Warned = today, 0, nil
	}
	if err := fn(&cfg, &st); err != nil {
		return err
	}
	if after, _ := json.Marshal(cfg); !bytes.Equal(after, cfgBefore) {
		err = writeJSON(configFile(), cfg, 0o600)
	}
	if after, _ := json.Marshal(st); !bytes.Equal(after, stBefore) {
		err = errors.Join(err, writeJSON(stateFile(), st, 0o600))
	}
	return errors.Join(err, publish(&cfg, &st))
}

// publish tells the filter what is allowed. The filter cannot read the config itself.
func publish(cfg *config, st *state) error {
	rules := cfg.rules()
	slices.Sort(rules)
	want := allowList{cfg.Paused, slices.Compact(rules), int64(st.OpenUntil)}
	if want.OpenUntil <= now().Unix() {
		want.OpenUntil = 0
	}
	have, err := readJSON[allowList](allowFile())
	if err == nil && have.Paused == want.Paused && have.OpenUntil == want.OpenUntil && slices.Equal(have.Rules, want.Rules) {
		return nil
	}
	return writeJSON(allowFile(), want, 0o644)
}

func (cfg *config) rules() []string {
	rules := append([]string{}, cfg.Sites...)
	for _, b := range bundles {
		if slices.Contains(cfg.Bundles, b.id) {
			rules = append(rules, b.rules...)
		}
	}
	return rules
}

var hostRE = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

func validHost(h string) bool { return len(h) >= 4 && len(h) <= 253 && hostRE.MatchString(h) }

// cleanHost turns "https://www.Example.com/page" into "example.com".
func cleanHost(text string) (string, error) {
	const bad = userError("That is not a valid website name")
	text = strings.ToLower(strings.TrimSpace(text))
	if !strings.Contains(text, "://") {
		text = "http://" + text
	}
	u, err := url.Parse(text)
	if err != nil {
		return "", bad
	}
	host := strings.TrimRight(u.Hostname(), ".")
	if strings.ContainsFunc(host, func(r rune) bool { return r > 127 }) { // such as école.fr
		host, err = idna.Lookup.ToASCII(host)
	}
	host = strings.TrimPrefix(host, "www.")
	if err != nil || !validHost(host) || slices.Contains([]string{"co.uk", "gouv.fr", "github.io", "com.fr"}, host) {
		return "", bad
	}
	return host, nil
}

func matches(host string, rules []string) bool {
	return slices.ContainsFunc(rules, func(r string) bool {
		if exact, ok := strings.CutPrefix(r, "="); ok {
			return host == exact
		}
		return host == r || strings.HasSuffix(host, "."+r)
	})
}

type result struct {
	out, err string
	ok       bool
}

func runCommand(input, name string, args ...string) result {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var out, errs bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.WaitDelay = strings.NewReader(input), &out, &errs, time.Second
	err := cmd.Run()
	if err != nil {
		fmt.Fprintf(&errs, " (%v)", err)
	}
	// ErrWaitDelay: the command itself succeeded, but left something running in the background.
	return result{out.String(), strings.TrimSpace(errs.String()), err == nil || errors.Is(err, exec.ErrWaitDelay)}
}

func (cfg *config) account() (*user.User, int, error) {
	u, err := lookup(cfg.User)
	if err != nil {
		return nil, 0, err
	}
	uid, err := strconv.Atoi(u.Uid)
	return u, uid, err
}

func unix(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }
