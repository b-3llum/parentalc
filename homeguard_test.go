package main

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var day = hours{"09:00", "21:00", 0}

func at(clock string) time.Time { // a Monday, unless a date is given
	if len(clock) == 5 {
		clock = "2026-01-05 " + clock
	}
	t, err := time.ParseInLocation("2006-01-02 15:04", clock, time.Local)
	if err != nil {
		panic(err)
	}
	return t
}

func TestTimeLeft(t *testing.T) {
	late, capped := hours{"09:00", "23:00", 0}, hours{"09:00", "21:00", 60}
	night := at("21:30")
	for _, c := range []struct {
		name          string
		at            time.Time
		week, weekend hours
		st            state
		left          float64
		why           string
	}{
		{"opening", at("09:00"), day, day, state{}, 720, ""},
		{"last minute", at("20:59"), day, day, state{}, 1, ""},
		{"too early", at("08:59"), day, day, state{}, 0, "Outside hours (09:00 to 21:00)"},
		{"closing", at("21:00"), day, day, state{}, 0, "Outside hours (09:00 to 21:00)"},
		{"weekend hours", at("2026-01-10 22:00"), day, late, state{}, 60, ""},
		{"not on Monday", at("22:00"), day, late, state{}, 0, "Outside hours (09:00 to 21:00)"},
		{"limit", at("12:00"), capped, day, state{Used: 1800}, 30, ""},
		{"limit reached", at("12:00"), capped, day, state{Used: 3600}, 0, "Daily limit reached"},
		{"closing before the limit", at("20:50"), capped, day, state{}, 10, ""},
		{"extra time", night, day, day, state{Until: unix(night) + 1800}, 30, ""},
		{"extra time over", night, day, day, state{Until: unix(night) - 1}, 0, "Outside hours (09:00 to 21:00)"},
		{"lock beats extra time", at("12:00"), day, day, state{Locked: true, Until: unix(at("13:00"))}, 0, "Locked by you"},
		{"broken hours lock", at("12:00"), hours{}, day, state{}, 0, "The hours are not set correctly"},
	} {
		left, why := timeLeft(&config{Week: c.week, Weekend: c.weekend}, &c.st, c.at)
		if left != c.left || why != c.why {
			t.Errorf("%s: got %v %q, want %v %q", c.name, left, why, c.left, c.why)
		}
	}
	for _, bad := range []string{"9:00", "24:00", "12:60", "", "12:00\n"} {
		if _, err := minutes(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestPasswordFromThePythonVersion(t *testing.T) {
	const stored = "hOG04NRQYQv40vYxlM9zzQ==$x5FUJX69LdWf6RUqIwercoiURXT4p1lXuphPDEgYl35JqrUuLaDX7aoz5zdmpuXC5g2mcOyZinvrLCv7uPgOIw=="
	if !checkPassword("integration-pass", stored) || checkPassword("integration-pasS", stored) {
		t.Error("an old password must keep working")
	}
	for _, bad := range []string{"", "$", "x", "$abc"} {
		if checkPassword("", bad) {
			t.Errorf("%q accepted an empty password", bad)
		}
	}
	if own := hashPassword("secret", nil); !checkPassword("secret", own) {
		t.Error("own hash refused")
	}
}

// fake is a PC with a kid logged in twice, at a fixed time.
type fake struct {
	clock time.Time
	ran   []string
	out   map[string]string
}

func newFake(t *testing.T) *fake {
	dir := t.TempDir()
	f := &fake{clock: at("12:00"), out: map[string]string{
		"loginctl list-sessions":  "3 1001 kid seat0\n4 1001 kid -\n5 1000 parent seat0\n",
		"loginctl show-session 3": "Name=kid\nClass=user\nActive=yes\nLockedHint=yes\n",
		"loginctl show-session 4": "Name=kid\nClass=user\nActive=no\n",
		"loginctl show-session 5": "Name=parent\nClass=user\nActive=no\n",
	}}
	oldEtc, oldVar, oldProxy, oldNow, oldRun, oldLookup := etcDir, varDir, proxyDir, now, run, lookup
	t.Cleanup(func() {
		etcDir, varDir, proxyDir, now, run, lookup = oldEtc, oldVar, oldProxy, oldNow, oldRun, oldLookup
	})
	etcDir, varDir, proxyDir = dir, dir, dir
	now = func() time.Time { return f.clock }
	lookup = func(name string) (*user.User, error) {
		return &user.User{Username: name, Uid: "1001", HomeDir: "/home/" + name}, nil
	}
	run = func(_, name string, args ...string) result {
		line := name + " " + strings.Join(args, " ")
		f.ran = append(f.ran, line)
		for prefix, out := range f.out {
			if strings.HasPrefix(line, prefix) {
				return result{out: out, ok: true}
			}
		}
		return result{ok: true}
	}
	must(t, writeJSON(configFile(), config{User: "kid", Password: "x", Week: day, Weekend: day, Sites: []string{"example.com"}}, 0o600))
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// tick runs one round and returns the commands that change something.
func (f *fake) tick(t *testing.T) (did []string) {
	t.Helper()
	f.ran = nil
	_, err := tick(0)
	must(t, err)
	for _, c := range f.ran {
		if strings.HasPrefix(c, "chage") || strings.HasPrefix(c, "loginctl lock") || strings.HasPrefix(c, "loginctl term") {
			did = append(did, c)
		}
	}
	return did
}

func expect(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestLockThenLogOut(t *testing.T) {
	f := newFake(t)
	expect(t, f.tick(t), "chage -E -1 kid")
	expect(t, f.tick(t))
	must(t, act(action{Op: "lock", On: true}))
	expect(t, f.tick(t), "chage -E 1 kid", "loginctl lock-session 3", "loginctl lock-session 4")
	f.clock = f.clock.Add((graceSecs - 1) * time.Second)
	expect(t, f.tick(t), "loginctl lock-session 3", "loginctl lock-session 4")
	f.clock = f.clock.Add(time.Second)
	expect(t, f.tick(t), "loginctl terminate-user kid")
	must(t, act(action{Op: "lock"}))
	expect(t, f.tick(t), "chage -E -1 kid")
	must(t, act(action{Op: "lock", On: true})) // the grace period starts again
	expect(t, f.tick(t), "chage -E 1 kid", "loginctl lock-session 3", "loginctl lock-session 4")
}

func TestTimeCountsAndWarns(t *testing.T) {
	f := newFake(t)
	f.clock = at("20:50")
	_, err := tick(8 * time.Second)
	must(t, err)
	_, err = tick(time.Hour) // after a hang, only a little is counted
	must(t, err)
	st, _ := readJSON[state](stateFile())
	if st.Used != 28 {
		t.Errorf("used %v s, want 28", st.Used)
	}
	warnings := 0
	for _, c := range f.ran {
		if strings.Contains(c, "notify-send") && strings.Contains(c, "about 10 min") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Errorf("%d warnings, want 1", warnings)
	}
}

func TestSwitchingAccount(t *testing.T) {
	f := newFake(t)
	must(t, act(action{Op: "lock", On: true}))
	f.tick(t)
	before, _ := os.ReadFile(stateFile())
	f.ran = nil
	must(t, initialize("kid"))
	expect(t, f.ran)
	if after, _ := os.ReadFile(stateFile()); string(after) != string(before) {
		t.Error("an update must keep the state")
	}
	must(t, initialize("sibling"))
	expect(t, f.ran, "chage -E -1 kid")
	expect(t, f.tick(t), "chage -E -1 sibling")
	if cfg, _ := readJSON[config](configFile()); !slices.Equal(cfg.Sites, []string{"example.com"}) {
		t.Error("sites were lost")
	}
	must(t, os.WriteFile(configFile(), []byte("{broken"), 0o600))
	if initialize("kid") == nil {
		t.Error("broken settings must not be replaced silently")
	}
}

func TestLockIsAppliedAtOnce(t *testing.T) {
	newFake(t)
	ticks, stop, done := make(chan time.Time, 9), make(chan struct{}), make(chan struct{})
	go func() {
		loop(func(time.Duration) (float64, error) { ticks <- time.Now(); return 60, nil }, stop)
		close(done)
	}()
	<-ticks
	time.Sleep(300 * time.Millisecond)
	if len(ticks) != 0 {
		t.Error("ticked without a reason")
	}
	start := time.Now()
	must(t, act(action{Op: "lock", On: true}))
	select {
	case at := <-ticks:
		if at.Sub(start) > 600*time.Millisecond {
			t.Error("too slow:", at.Sub(start))
		}
	case <-time.After(3 * time.Second):
		t.Error("the lock was not noticed")
	}
	close(stop)
	<-done
}

func TestLoopSurvivesACrash(t *testing.T) {
	newFake(t)
	n, stop, done := make(chan int, 9), make(chan struct{}), make(chan struct{})
	go func() {
		loop(func(time.Duration) (float64, error) { n <- 1; panic("boom") }, stop)
		close(done)
	}()
	<-n
	must(t, act(action{Op: "lock", On: true}))
	select {
	case <-n:
	case <-time.After(3 * time.Second):
		t.Error("the loop died")
	}
	close(stop)
	<-done
}

func TestActions(t *testing.T) {
	newFake(t)
	for _, a := range []action{{Op: "allow", Host: "nope"}, {Op: "bonus"}, {Op: "bonus", Min: 241}, {Op: "bundle", ID: "x"},
		{Op: "hours", Week: newHours{"10:00", "09:00", 0}, Weekend: newHours{"09:00", "10:00", 0}}, {Op: "notify", Mode: "x"}, {}} {
		var friendly userError
		if err := act(a); !errors.As(err, &friendly) {
			t.Errorf("%+v: %v", a, err)
		}
	}
	must(t, act(action{Op: "allow", Host: "https://www.New.org/page"}))
	must(t, act(action{Op: "bundle", ID: "khan", On: true}))
	allow, err := readJSON[allowList](allowFile())
	must(t, err)
	if !matches("new.org", allow.Rules) || !matches("www.khanacademy.org", allow.Rules) || allow.Paused {
		t.Errorf("%+v", allow)
	}
	must(t, act(action{Op: "deny", Host: "new.org"}))
	must(t, act(action{Op: "bundle", ID: "khan"}))
	must(t, act(action{Op: "pause", On: true}))
	allow, _ = readJSON[allowList](allowFile())
	if !reflect.DeepEqual(allow, allowList{true, []string{"example.com"}, 0}) {
		t.Errorf("%+v", allow)
	}
}

func TestThingsThatHappenOnce(t *testing.T) {
	f := newFake(t)
	var input string
	fakeRun := run
	run = func(in, name string, args ...string) result {
		if name == "runuser" {
			input = in
		}
		return fakeRun(in, name, args...)
	}
	must(t, act(action{Op: "message", Text: " Dinner $(reboot) <b> "}))
	if input != "Dinner $(reboot) &lt;b&gt;" || strings.Contains(strings.Join(f.ran, "\n"), "Dinner") {
		t.Errorf("sent %q", input)
	}
	must(t, act(action{Op: "logout"}))
	must(t, act(action{Op: "poweroff"}))
	expect(t, f.ran[len(f.ran)-1:], "systemctl poweroff")
	if !slices.Contains(f.ran, "loginctl terminate-user kid") {
		t.Error("not logged out")
	}
	f.out["loginctl list-sessions"] = ""
	for _, a := range []action{{Op: "message", Text: "hi"}, {Op: "logout"}, {Op: "testnotify"}} {
		var friendly userError
		if err := act(a); !errors.As(err, &friendly) {
			t.Errorf("%s: %v", a.Op, err)
		}
	}
}

func TestKidIsToldAboutApprovals(t *testing.T) {
	f := newFake(t)
	var told []string
	broken := false
	fakeRun := run
	run = func(in, name string, args ...string) result {
		if name == "runuser" {
			told = append(told, in)
			return result{ok: !broken}
		}
		return fakeRun(in, name, args...)
	}
	must(t, act(action{Op: "allow", Host: "https://www.new.org/page"}))
	must(t, act(action{Op: "allow", Host: "new.org"})) // already open
	must(t, act(action{Op: "allow", Host: "back.org", Quiet: true}))
	must(t, act(action{Op: "deny", Host: "new.org"}))
	must(t, act(action{Op: "pause", On: true}))
	broken = true // the approval must stand anyway
	must(t, act(action{Op: "allow", Host: "later.org"}))
	f.out["loginctl list-sessions"] = ""
	must(t, act(action{Op: "allow", Host: "away.org"}))
	expect(t, told, "new.org is open now. Reload the page.", "later.org will open when the internet is back on.")
	allow, err := readJSON[allowList](allowFile())
	must(t, err)
	if !matches("later.org", allow.Rules) || !matches("away.org", allow.Rules) {
		t.Errorf("%+v", allow)
	}
}

func TestExtraTimeCanBeTakenBack(t *testing.T) {
	f := newFake(t)
	f.clock = at("21:30")
	must(t, act(action{Op: "bonus", Min: 30}))
	if v, _ := currentView(); v.Left != 30 || !v.Extra {
		t.Errorf("%+v", v)
	}
	must(t, act(action{Op: "endbonus"}))
	if v, _ := currentView(); v.Left != 0 || v.Extra {
		t.Errorf("%+v", v)
	}
}

func TestActivityLog(t *testing.T) {
	newFake(t)
	for _, n := range []int{0, 19, 20, 400} {
		must(t, os.WriteFile(logPath(now().AddDate(0, 0, -n).Format(time.DateOnly)), nil, 0o600))
	}
	pruneLog(now())
	if len(logDays()) != 2 {
		t.Error("kept:", logDays())
	}
	base := at("10:00").Unix()
	must(t, writeLog([]visit{{base, true, "example.com"}, {base + 60, false, "blocked.net"}, {base + 600, true, "example.com"}}, now()))
	got := readLog("2026-01-05")
	want := []logRow{{"example.com", true, "10:00", "10:10", base + 600}, {"blocked.net", false, "10:01", "10:01", base + 60}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	if len(readLog("../config")) != 0 {
		t.Error("read outside the log")
	}
}

func TestNotices(t *testing.T) {
	cfg := config{Notify: "names", Sites: []string{"example.com"}}
	seen := map[string]seenSite{"blocked.net": {1, 1110, 0}, "example.com": {1, 1110, 0}, "hidden.net": {1, 1110, 0}}
	st := state{Dismissed: map[string]int64{"hidden.net": 1}}
	n := newNotices(1100)
	check := func(at int64, want string) {
		t.Helper()
		if got := n.text(&cfg, &st, seen, at); got != want {
			t.Errorf("at %d: got %q, want %q", at, got, want)
		}
	}
	check(1115, "Tried to open: blocked.net")
	check(1120, "")
	seen["blocked.net"] = seenSite{2, 1125, 1125}
	check(1126, "Asked for: blocked.net")
	check(1200, "")
	n, cfg.Notify = newNotices(1100), "plain"
	check(1126, "Asked for: a blocked site")
}

func TestOwnPrograms(t *testing.T) {
	home := t.TempDir()
	must(t, os.Mkdir(filepath.Join(home, ".junk"), 0o755))
	for i := range 250 {
		must(t, os.WriteFile(filepath.Join(home, ".junk", strconv.Itoa(i)), nil, 0o755))
	}
	must(t, os.Symlink("/bin/sh", filepath.Join(home, "link")))
	for _, f := range []struct {
		name string
		mode os.FileMode
	}{{"notes.txt", 0o600}, {"tool", 0o755}, {"game.AppImage", 0o600}} {
		time.Sleep(20 * time.Millisecond)
		must(t, os.WriteFile(filepath.Join(home, f.name), nil, f.mode))
	}
	old := time.Unix(0, 0) // pretending to be old does not help
	must(t, os.Chtimes(filepath.Join(home, "tool"), old, old))
	got := ownPrograms(home)
	newest := got[:2]
	slices.Sort(newest)
	expect(t, newest, "game.AppImage", "tool")
	if len(got) != 201 || got[200] != "and 52 older ones" {
		t.Error(len(got), got[len(got)-1])
	}
}

func TestWatching(t *testing.T) {
	f := newFake(t)
	f.out["tailscale ip"] = "100.64.0.1\n"
	f.out["ss "] = "LISTEN 0 10 *:3389 *:* ino:1 sk:1 <->\nLISTEN 0 10 *:3390 *:* uid:1001 ino:2 <->\nLISTEN 0 10 *:8000 *:* uid:1002 <->\n"
	if sharedPort(1001) != 3390 || sharedPort(1002) != 0 || sharedPort(100) != 0 {
		t.Error("wrong port owner")
	}
	must(t, act(action{Op: "watch", On: true}))
	firewallAt := slices.IndexFunc(f.ran, func(c string) bool { return strings.HasPrefix(c, "nft -f") })
	shareAt := slices.IndexFunc(f.ran, func(c string) bool { return strings.Contains(c, "grdctl rdp enable") })
	if firewallAt < 0 || shareAt < firewallAt {
		t.Error("the port must be closed to the local network first")
	}
	v, err := currentView()
	must(t, err)
	if v.Watch == nil || v.Watch.Address != "100.64.0.1:3390" || len(v.Watch.Password) < 20 {
		t.Errorf("%+v", v.Watch)
	}
	rules, _ := os.ReadFile(filepath.Join(etcDir, "rules.nft"))
	if !strings.Contains(string(rules), `iifname != "tailscale0" tcp dport 3389-3399 drop`) {
		t.Error("remote desktop is open to the network")
	}
	f.clock = f.clock.Add(61 * time.Minute)
	f.tick(t)
	if st, _ := readJSON[state](stateFile()); st.WatchUntil != 0 || st.Watch != nil {
		t.Error("watching did not end by itself")
	}
}

func TestUnserve(t *testing.T) {
	for status, want := range map[string]bool{
		`{"Web":{"pc.x.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8787"},"/o":{"Proxy":"http://127.0.0.1:9"}}}}}`: true,
		`{"Web":{"pc.x.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3000"}}}}}`:                                     false,
		`{}`: false, ``: false,
	} {
		f := newFake(t)
		f.out["tailscale serve status"] = status
		must(t, unserve())
		if got := slices.Contains(f.ran, "tailscale serve --https=443 --set-path=/ off"); got != want {
			t.Errorf("%s: %v", status, got)
		}
	}
}
