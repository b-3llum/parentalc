package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ---------- live view of the screen, through GNOME's own screen sharing ----------

const watchOn = `set -e; umask 077
d="$HOME/.local/share/homeguard-view"; mkdir -p "$d"
[ -s "$d/cert.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=homeguard \
  -keyout "$d/key.pem" -out "$d/cert.pem" 2>/dev/null
grdctl rdp set-tls-key "$d/key.pem"
grdctl rdp set-tls-cert "$d/cert.pem"
grdctl rdp enable-view-only
grdctl rdp set-credentials homeguard
grdctl rdp enable
systemctl --user start gnome-remote-desktop.service`

const watchOff = `systemctl --user stop gnome-remote-desktop.service; grdctl rdp disable && grdctl rdp clear-credentials`

var portRE = regexp.MustCompile(`:(33[89]\d)\s`)

// sharedPort is the remote desktop port opened by this user, or 0.
func sharedPort(uid int) int {
	for _, line := range strings.Split(run("", "ss", "-ltnHe").out, "\n") {
		m := portRE.FindStringSubmatch(line)
		if m == nil || !slices.Contains(strings.Fields(line), fmt.Sprintf("uid:%d", uid)) {
			continue
		}
		if port, _ := strconv.Atoi(m[1]); port >= 3389 && port <= 3399 {
			return port
		}
	}
	return 0
}

func watchStart() error {
	ip := strings.TrimSpace(run("", "tailscale", "ip", "-4").out)
	if ip == "" {
		return userError("Set up Tailscale first")
	}
	password := rand.Text()
	var cfg config
	err := withStore(func(c *config, st *state) error {
		if !anyActive(sessions(c.User)) {
			return userError("Nobody is using that account right now")
		}
		st.WatchUntil, st.Watch = unix(now())+3600, &watching{Password: password}
		cfg = *c
		return nil
	})
	if err != nil {
		return err
	}
	_, uid, err := cfg.account()
	if err == nil {
		err = firewall(&cfg) // the port must be closed to the local network before anything listens on it
	}
	if err != nil {
		return errors.Join(userError("The firewall could not be set, so the screen was not shared"), watchStop())
	}
	r, port := cfg.asUser(password+"\n", watchOn), 0
	for i := 0; r.ok && port == 0 && i < 20; i++ {
		if port = sharedPort(uid); port == 0 {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if port == 0 {
		fmt.Fprintln(os.Stderr, "screen sharing failed:", r.err)
		watchStop()
		return userError("Screen sharing did not start. The account must be logged in with its password")
	}
	return withStore(func(_ *config, st *state) error {
		st.Watch = &watching{fmt.Sprintf("%s:%d", ip, port), "homeguard", password}
		return nil
	})
}

func watchStop() error {
	var cfg config
	err := withStore(func(c *config, st *state) error {
		cfg = *c
		_, uid, err := c.account()
		if err != nil {
			return err
		}
		off := c.asUser("", watchOff).ok || sharedPort(uid) == 0
		st.Watch, st.WatchUntil = nil, 0
		if !off {
			st.WatchUntil = 1 // already over: try again at the next tick
		}
		return nil
	})
	if err != nil {
		return err
	}
	return firewall(&cfg)
}

// unserve removes the panel from Tailscale Serve, leaving anything else served from this PC alone.
func unserve() error {
	var s struct {
		Web map[string]struct {
			Handlers map[string]struct{ Proxy string }
		}
	}
	if json.Unmarshal([]byte(run("", "tailscale", "serve", "status", "--json").out), &s) != nil {
		return nil
	}
	for host, site := range s.Web {
		if strings.HasSuffix(host, ":443") && site.Handlers["/"].Proxy == fmt.Sprintf("http://127.0.0.1:%d", panelPort) {
			if r := run("", "tailscale", "serve", "--https=443", "--set-path=/", "off"); !r.ok {
				return errors.New("Could not remove the panel from Tailscale. Run: sudo tailscale serve --https=443 --set-path=/ off")
			}
			return nil
		}
	}
	return nil
}

// ---------- what is on the computer (only looked up when the panel asks) ----------

var (
	nameRE   = regexp.MustCompile(`(?m)^Name=(.+)$`)
	hiddenRE = regexp.MustCompile(`(?m)^NoDisplay=true`)
	scopeRE  = regexp.MustCompile(`/(app-|snap\.)[^/]*\.scope`)
)

func installed() []string {
	names := []string{}
	for _, dir := range []string{"/usr/share/applications", "/var/lib/snapd/desktop/applications",
		"/var/lib/flatpak/exports/share/applications"} {
		files, _ := filepath.Glob(dir + "/*.desktop")
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			entry, _, _ := strings.Cut(string(data), "\n[Desktop Action")
			if m := nameRE.FindStringSubmatch(entry); m != nil && !hiddenRE.MatchString(entry) {
				names = append(names, strings.TrimSpace(m[1]))
			}
		}
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return slices.Compact(names)
}

// ownPrograms lists programs in the user's own folder, newest first, so that a new game cannot hide
// behind a pile of old files. It looks at names only: it never opens the files or follows links.
func ownPrograms(home string) []string {
	type program struct {
		name string
		at   time.Time
	}
	const shown = 200
	var found []program
	budget := 300_000
	filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
		if budget--; budget < 0 {
			return filepath.SkipAll
		}
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if info.Mode()&0o111 != 0 || ext == ".appimage" || ext == ".exe" || ext == ".deb" {
			at := info.ModTime()
			if s, ok := info.Sys().(*syscall.Stat_t); ok { // when it got here: this one cannot be set by hand
				at = changed(s)
			}
			name, _ := filepath.Rel(home, path)
			found = append(found, program{name, at})
		}
		return nil
	})
	slices.SortStableFunc(found, func(a, b program) int { return b.at.Compare(a.at) })
	out := []string{}
	for _, p := range found[:min(len(found), shown)] {
		out = append(out, p.name)
	}
	if len(found) > shown {
		out = append(out, fmt.Sprintf("and %d older ones", len(found)-shown))
	}
	if budget < 0 {
		out = append(out, "The folder is very large, so some files were not checked")
	}
	return out
}

func running(uid int, home string) []string {
	out := []string{}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if err != nil {
			continue
		}
		if s, ok := info.Sys().(*syscall.Stat_t); !ok || int(s.Uid) != uid {
			continue
		}
		exe, err1 := os.Readlink(dir + "/exe")
		group, err2 := os.ReadFile(dir + "/cgroup")
		if err1 != nil || err2 != nil {
			continue
		}
		own := slices.ContainsFunc([]string{home + "/", "/tmp/", "/var/tmp/", "/dev/shm/"},
			func(p string) bool { return strings.HasPrefix(exe, p) })
		if own {
			out = append(out, exe)
		} else if scopeRE.Match(group) {
			out = append(out, filepath.Base(exe))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
