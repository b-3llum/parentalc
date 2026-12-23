package main

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The agent runs as root: hours, lock, firewall and notifications.

var clockRE = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

func minutes(hhmm string) (float64, error) {
	if !clockRE.MatchString(hhmm) {
		return 0, userError("Times look like 09:00")
	}
	t, _ := time.Parse("15:04", hhmm)
	return float64(t.Hour()*60 + t.Minute()), nil
}

// timeLeft gives the minutes left before the lock, and why it is locked (or "").
func timeLeft(cfg *config, st *state, at time.Time) (float64, string) {
	if st.Locked {
		return 0, "Locked by you"
	}
	day := cfg.Week
	if at.Weekday() == time.Saturday || at.Weekday() == time.Sunday {
		day = cfg.Weekend
	}
	cur := float64(at.Hour()*60+at.Minute()) + float64(at.Second())/60
	start, err1 := minutes(day.Start)
	end, err2 := minutes(day.End)
	left, why := end-cur, ""
	if err1 != nil || err2 != nil {
		left, why = 0, "The hours are not set correctly"
	} else if cur < start || cur >= end {
		left, why = 0, fmt.Sprintf("Outside hours (%s to %s)", day.Start, day.End)
	} else if day.Cap > 0 {
		capped := float64(day.Cap) - st.Used/60
		left = min(left, capped)
		if capped <= 0 {
			left, why = 0, "Daily limit reached"
		}
	}
	if extra := (st.Until - unix(at)) / 60; extra > left {
		return extra, ""
	}
	return left, why
}

type session struct {
	id     string
	active bool // in the foreground
}

// sessions lists a user's logins. LockedHint is ignored: the user can set it themselves.
func sessions(name string) (out []session) {
	for _, line := range strings.Split(run("", "loginctl", "list-sessions", "--no-legend").out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		props := map[string]string{}
		for _, l := range strings.Split(run("", "loginctl", "show-session", f[0], "-p", "Name", "-p", "Class", "-p", "Active").out, "\n") {
			k, v, _ := strings.Cut(l, "=")
			props[k] = v
		}
		if props["Name"] == name && strings.HasPrefix(props["Class"], "user") && !strings.HasPrefix(props["Class"], "user-") {
			out = append(out, session{f[0], props["Active"] == "yes"})
		}
	}
	return out
}

func anyActive(s []session) bool {
	return slices.ContainsFunc(s, func(s session) bool { return s.active })
}

// setExpired: an expired account cannot log in or unlock, but its open programs keep running.
func setExpired(name string, expired bool) bool {
	when := "-1"
	if expired {
		when = "1"
	}
	return run("", "chage", "-E", when, name).ok
}

func (cfg *config) asUser(input, script string) result {
	u, uid, err := cfg.account()
	if err != nil {
		return result{err: err.Error()}
	}
	dir := fmt.Sprintf("/run/user/%d", uid)
	return run(input, "runuser", "-u", u.Username, "--", "env", "HOME="+u.HomeDir, "XDG_RUNTIME_DIR="+dir,
		"DBUS_SESSION_BUS_ADDRESS=unix:path="+dir+"/bus", "sh", "-c", script)
}

func firewall(cfg *config) error {
	_, uid, err := cfg.account()
	if err != nil {
		return err
	}
	st, _ := readJSON[state](stateFile())
	inward, replies := "", ""
	if cfg.Desktop || st.WatchUntil != 0 {
		// Remote desktop is only reachable through Tailscale, and not from this PC itself.
		inward = `  chain in {
    type filter hook input priority 0; policy accept;
    iifname != "tailscale0" tcp dport 3389-3399 drop
  }
`
		replies = "    oifname \"tailscale0\" tcp sport 3389-3399 ct direction reply accept\n"
	}
	rules := fmt.Sprintf(`table inet homeguard
delete table inet homeguard
table inet homeguard {
%s  chain out {
    type filter hook output priority 0; policy accept;
    meta skuid != %d accept
    tcp dport %d reject
    ip daddr 127.0.0.0/8 accept
    ip6 daddr ::1 accept
%s    meta l4proto tcp reject with tcp reset
    reject
  }
}
`, inward, uid, panelPort, replies)
	path := filepath.Join(etcDir, "rules.nft")
	if err := os.WriteFile(path, []byte(rules), 0o644); err != nil {
		return err
	}
	if r := run("", "nft", "-f", path); !r.ok {
		return errors.New("firewall: " + r.err)
	}
	return nil
}

func firewallOK() bool { return run("", "nft", "list", "table", "inet", "homeguard").ok }

// tick checks the clock and enforces it. It returns the minutes left.
func tick(elapsed time.Duration) (left float64, err error) {
	var cfg config
	var live []session
	var warn string
	var lock, end, unwatch bool
	err = withStore(func(c *config, st *state) error {
		live = sessions(c.User)
		if anyActive(live) {
			st.Used += min(elapsed, 2*tickEvery).Seconds()
		}
		at := now()
		left, _ = timeLeft(c, st, at)
		lock = left <= 0
		if (st.Expired == nil || *st.Expired != lock) && setExpired(c.User, lock) {
			st.Expired = &lock
		}
		if lock {
			if st.LockedSince == 0 {
				st.LockedSince = unix(at)
			}
			grace := float64(graceSecs)
			if c.Grace != nil {
				grace = *c.Grace
			}
			end = unix(at)-st.LockedSince >= grace
		} else {
			st.LockedSince = 0
			var due []int
			for _, m := range []int{15, 5, 1} {
				if left <= float64(m) {
					due = append(due, m)
				}
			}
			if len(due) == 0 {
				st.Warned = nil
			} else if !slices.Contains(st.Warned, slices.Min(due)) {
				st.Warned = due
				warn = fmt.Sprintf("The computer locks in about %.0f min. Save your work: programs close %d min after that.",
					max(1, math.Round(left)), graceSecs/60)
			}
		}
		unwatch = len(live) > 0 && st.WatchUntil > 0 && st.WatchUntil <= unix(at)
		cfg = *c
		return nil
	})
	if err != nil {
		return 0, err
	}
	switch {
	case end && len(live) > 0: // the lock screen runs as the user, so it cannot be the only barrier
		run("", "loginctl", "terminate-user", cfg.User)
	case lock:
		for _, s := range live {
			run("", "loginctl", "lock-session", s.id)
		}
	case warn != "" && len(live) > 0:
		cfg.asUser("", "notify-send -u critical 'Computer time' '"+warn+"'")
	}
	if unwatch {
		err = watchStop()
	}
	if !firewallOK() {
		err = errors.Join(err, firewall(&cfg))
	}
	return left, err
}

func wakeStamp() time.Time {
	info, err := os.Stat(wakeFile())
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func safely(what string, fn func() error) { // keep enforcing whatever happens
	defer func() {
		if e := recover(); e != nil {
			fmt.Fprintln(os.Stderr, what, "crashed:", e)
		}
	}()
	if err := fn(); err != nil {
		fmt.Fprintln(os.Stderr, what, "failed:", err)
	}
}

// loop ticks every 10 seconds, when the time runs out, and right after a change from the panel or a command.
func loop(tick func(time.Duration) (float64, error), stop <-chan struct{}) {
	last := time.Now()
	for {
		pause, stamp := tickEvery, wakeStamp()
		safely("tick", func() error {
			start := time.Now()
			left, err := tick(start.Sub(last))
			last = start
			if left > 0 {
				pause = min(pause, time.Duration(left*float64(time.Minute))+50*time.Millisecond)
			}
			return err
		})
		for end := time.Now().Add(pause); time.Now().Before(end) && wakeStamp().Equal(stamp); {
			select {
			case <-stop:
				return
			case <-time.After(min(time.Until(end), 250*time.Millisecond)):
			}
		}
	}
}

// ---------- phone notifications (ntfy.sh, off by default) ----------

type notices struct {
	start, sent  int64
	asked, tried map[string]int64
}

// text says what is new since the last time, or "".
func (n *notices) text(cfg *config, st *state, seen map[string]seenSite, at int64) string {
	rules := cfg.rules()
	var asked, tried []string
	for _, h := range slices.Sorted(maps.Keys(seen)) {
		e := seen[h]
		if !validHost(h) || matches(h, rules) {
			continue
		}
		_, hidden := st.Dismissed[h]
		told, known := n.tried[h]
		if e.Asked > max(n.asked[h], n.start) {
			asked = append(asked, h)
		} else if !hidden && e.T > n.start && (!known || e.T > told+3600) && at-n.sent >= 60 {
			tried = append(tried, h) // one page can trip dozens of blocks, so these go out once a minute at most
		}
	}
	for _, h := range asked {
		n.asked[h], n.tried[h] = at, at
	}
	for _, h := range tried {
		n.tried[h], n.sent = at, at
	}
	var out []string
	add := func(what string, hosts []string) {
		if len(hosts) == 0 {
			return
		}
		names := "a blocked site"
		if cfg.Notify == "names" {
			names = strings.Join(hosts[:min(5, len(hosts))], ", ")
			if len(hosts) > 5 {
				names += fmt.Sprintf(" and %d more", len(hosts)-5)
			}
		}
		out = append(out, what+": "+names)
	}
	add("Asked for", asked)
	add("Tried to open", tried)
	return strings.Join(out, "\n")
}

func newNotices(at int64) *notices {
	return &notices{start: at, asked: map[string]int64{}, tried: map[string]int64{}}
}

var ntfy = "https://ntfy.sh/"

// push sends a notification to the parent's phone.
func push(cfg *config, text string) error {
	req, err := http.NewRequest("POST", ntfy+cfg.Topic, strings.NewReader(text))
	if err != nil {
		return err
	}
	req.Header.Set("Title", "Homeguard")
	res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode >= 300 {
		return errors.New(res.Status)
	}
	return nil
}

func notifier() {
	n := newNotices(now().Unix())
	for ; ; time.Sleep(5 * time.Second) {
		safely("notification", func() error {
			cfg, err := readJSON[config](configFile())
			if err != nil || cfg.Notify == "" || cfg.Notify == "off" || cfg.Topic == "" {
				n.start = now().Unix()
				return nil
			}
			st, _ := readJSON[state](stateFile())
			seen, _ := readJSON[map[string]seenSite](seenFile())
			text := n.text(&cfg, &st, seen, now().Unix())
			if text == "" {
				return nil
			}
			return push(&cfg, text)
		})
	}
}
