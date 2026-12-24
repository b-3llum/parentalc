package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func put(t *testing.T, text string, path ...string) {
	t.Helper()
	p := filepath.Join(path...)
	must(t, os.MkdirAll(filepath.Dir(p), 0o755))
	must(t, os.WriteFile(p, []byte(text), 0o600))
}

func TestStatistics(t *testing.T) {
	f := newFake(t)
	oldProc, oldSys := procDir, sysDir
	t.Cleanup(func() { procDir, sysDir = oldProc, oldSys })
	procDir, sysDir = t.TempDir(), t.TempDir()
	card := filepath.Join(sysDir, "class/net")
	system := func(busy, idle, bytes int) {
		put(t, fmt.Sprintf("cpu  %d 0 0 %d 0 0 0 0 9 9\ncpu0 1 1 1 1\n", busy, idle), procDir, "stat")
		put(t, fmt.Sprint(bytes), card, "wlp1s0/statistics/rx_bytes")
	}
	screen := func(day string, secs float64) {
		must(t, withStore(func(_ *config, st *state) error { st.Date, st.Used = day, secs; return nil }))
	}
	put(t, "", card, "wlp1s0/device")
	put(t, "999999999", card, "tailscale0/statistics/rx_bytes")
	put(t, "MemTotal: 1000 kB\nMemFree: 1 kB\nMemAvailable: 250 kB\n", procDir, "meminfo")
	put(t, "7200.55 100.0\n", procDir, "uptime")
	put(t, "nvme\n", sysDir, "class/hwmon/hwmon0/name")
	put(t, "coretemp\n", sysDir, "class/hwmon/hwmon1/name")
	put(t, "61000\n", sysDir, "class/hwmon/hwmon1/temp1_input")
	for _, d := range []string{"2025-12-15", "2025-12-16", "2025-12-17"} { // 21, 20 and 19 days ago
		must(t, os.WriteFile(statsPath(d), nil, 0o600))
	}
	system(100, 900, 0)
	screen("2026-01-05", 600)

	m := newMeter()
	f.clock = f.clock.Add(time.Minute)
	system(150, 950, 6144000)
	screen("2026-01-05", 660)
	must(t, m.record())
	if got := readSamples("2026-01-05"); len(got) != 1 || got[0] != (sample{f.clock.Unix(), 660, 50, 75, 100, 61}) {
		t.Fatalf("%+v", got)
	}
	expect(t, statsDays(), "2025-12-17", "2026-01-05")

	m = newMeter() // a restart must not lose or repeat screen time
	screen("2026-01-05", 700)
	f.clock = f.clock.Add(time.Minute)
	must(t, m.record())
	put(t, string(must1(os.ReadFile(statsPath("2026-01-05"))))+"17676", statsPath("2026-01-05")) // cut short by a crash

	base := at("10:00").Unix()
	must(t, writeLog([]visit{{base, true, "en.wikipedia.org"}, {base + 5, true, "upload.wikimedia.org"}, {base + 6, true, "fr.wikipedia.org"},
		{base + 400, true, "en.wikipedia.org"}, {base, false, "a.co.uk"}, {base, false, "b.co.uk"}}, now()))
	s := buildStats(1)
	if len(s.Screen) != 24 || *s.Screen[12] != 2.7 || *s.Screen[3] != 0 || s.Screen[13] != nil || s.Total != 12 {
		t.Error("screen time", s.Screen, s.Total)
	}
	if len(s.CPU) != 144 || *s.Mem[72] != 75 || *s.Temp[72] != 61 || s.CPU[71] != nil || s.Uptime != 120 || s.Disk <= 0 {
		t.Errorf("computer %+v", s)
	}
	if s.Sites != 2 || s.Tries != 2 || s.Opened[0] != (siteCount{"wikipedia.org", 2}) || s.Blocked[1].Site != "b.co.uk" {
		t.Errorf("sites %+v %+v", s.Opened, s.Blocked)
	}

	f.clock = at("2026-01-06 09:01") // the next day starts from zero
	screen("2026-01-06", 30)
	must(t, m.record())
	s = buildStats(7)
	if len(s.Screen) != 7 || *s.Screen[6] != 0.5 || *s.Screen[5] != 11.7 || s.Screen[0] != nil || s.Sites != 2 {
		t.Error("week", s.Screen, s.Sites)
	}
	if s = buildStats(20); len(s.Screen) != 20 || s.Since != "2026-01-05" {
		t.Error("all", s.Since, len(s.Screen))
	}
}

func must1[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
