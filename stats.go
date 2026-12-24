package main

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Statistics: one short line a minute, in one small file per day, kept as long as the activity log.
//
//	time, seconds of screen time so far that day, processor %, memory %, network KB/s, temperature (0: unknown)

var procDir, sysDir = "/proc", "/sys" // tests replace them

var statsName = regexp.MustCompile(`^stats-(\d{4}-\d\d-\d\d)\.txt$`)

func statsPath(day string) string { return filepath.Join(varDir, "stats-"+day+".txt") }

type sample struct {
	t                         int64
	used, cpu, mem, net, temp float64
}

func readSamples(day string) (out []sample) {
	data, _ := os.ReadFile(statsPath(day))
	for line := range strings.Lines(string(data)) {
		var s sample
		if n, _ := fmt.Sscan(line, &s.t, &s.used, &s.cpu, &s.mem, &s.net, &s.temp); n == 6 { // not half a line after a crash
			out = append(out, s)
		}
	}
	return out
}

// statsDays lists the days on record, oldest first.
func statsDays() (days []string) {
	entries, _ := os.ReadDir(varDir) // sorted by name
	for _, e := range entries {
		if m := statsName.FindStringSubmatch(e.Name()); m != nil {
			days = append(days, m[1])
		}
	}
	return days
}

// meter turns the counters of the system into rates.
type meter struct {
	at              time.Time
	busy, all, wire float64
}

func usedToday(day string) float64 {
	if st, err := readJSON[state](stateFile()); err == nil && st.Date == day {
		return st.Used
	}
	return 0
}

func newMeter() *meter {
	m := &meter{at: now()}
	m.busy, m.all = cpuTimes()
	m.wire = wireBytes()
	return m
}

func (m *meter) record() error {
	at := now()
	day := at.Format(time.DateOnly)
	busy, all := cpuTimes()
	wire := wireBytes()
	s := sample{t: at.Unix(), used: usedToday(day), mem: memoryUsed(), temp: temperature()}
	if all > m.all {
		s.cpu = min(100, max(0, 100*(busy-m.busy)/(all-m.all)))
	}
	if secs := at.Round(0).Sub(m.at.Round(0)).Seconds(); secs > 0 { // the counter restarts with the network card
		s.net = max(0, wire-m.wire) / 1024 / secs
	}
	m.at, m.busy, m.all, m.wire = at, busy, all, wire

	oldest := at.AddDate(0, 0, -keepDays).Format(time.DateOnly)
	for _, d := range statsDays() {
		if d <= oldest {
			os.Remove(statsPath(d))
		}
	}
	f, err := os.OpenFile(statsPath(day), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%d %.0f %.1f %.1f %.1f %.0f\n", s.t, s.used, s.cpu, s.mem, s.net, s.temp)
	return errors.Join(err, f.Close())
}

func recorder() {
	m := newMeter()
	for range time.Tick(time.Minute) {
		safely("statistics", m.record)
	}
}

func firstLine(path ...string) string {
	data, _ := os.ReadFile(filepath.Join(path...))
	line, _, _ := strings.Cut(string(data), "\n")
	return strings.TrimSpace(line)
}

func cpuTimes() (busy, all float64) {
	for i, f := range strings.Fields(firstLine(procDir, "stat")) {
		if i == 0 || i > 8 { // the guest times after that are already counted
			continue
		}
		n, _ := strconv.ParseFloat(f, 64)
		all += n
		if i != 4 && i != 5 { // idle, and waiting for the disk
			busy += n
		}
	}
	return busy, all
}

func memoryUsed() float64 {
	data, _ := os.ReadFile(filepath.Join(procDir, "meminfo"))
	var total, free float64
	for line := range strings.Lines(string(data)) {
		if f := strings.Fields(line); len(f) > 1 {
			switch n, _ := strconv.ParseFloat(f[1], 64); f[0] {
			case "MemTotal:":
				total = n
			case "MemAvailable:":
				free = n
			}
		}
	}
	if total == 0 {
		return 0
	}
	return 100 * (total - free) / total
}

// wireBytes counts what went through real network cards, so that Tailscale is not counted twice.
func wireBytes() (sum float64) {
	cards, _ := filepath.Glob(filepath.Join(sysDir, "class/net/*/device"))
	for _, c := range cards {
		for _, way := range []string{"rx_bytes", "tx_bytes"} {
			n, _ := strconv.ParseFloat(firstLine(filepath.Dir(c), "statistics", way), 64)
			sum += n
		}
	}
	return sum
}

// temperature is that of the processor, or 0 when the computer does not say.
func temperature() float64 {
	names, _ := filepath.Glob(filepath.Join(sysDir, "class/hwmon/*/name"))
	for _, want := range []string{"coretemp", "k10temp", "zenpower", "thinkpad", "acpitz"} {
		for _, n := range names {
			if firstLine(n) == want {
				if t, _ := strconv.ParseFloat(firstLine(filepath.Dir(n), "temp1_input"), 64); t > 0 && t < 150_000 {
					return t / 1000
				}
			}
		}
	}
	return 0
}

// ---------- what the panel shows ----------

type siteCount struct {
	Site string `json:"site"`
	N    int    `json:"n"`
}

type stats struct {
	Days    int         `json:"days"`
	From    int64       `json:"from"`
	Until   int64       `json:"until"`
	Since   string      `json:"since"`  // first day with statistics
	Screen  []*float64  `json:"screen"` // minutes per hour for one day, else per day; null: not recorded
	Total   float64     `json:"total"`  // minutes
	Opened  []siteCount `json:"opened"`
	Blocked []siteCount `json:"blocked"`
	Sites   int         `json:"sites"`
	Tries   int         `json:"tries"`
	Step    int64       `json:"step"` // seconds per point below
	CPU     []*float64  `json:"cpu"`
	Mem     []*float64  `json:"mem"`
	Net     []*float64  `json:"net"`
	Temp    []*float64  `json:"temp"`
	Disk    float64     `json:"disk"`    // % full
	DiskGB  float64     `json:"disk_gb"` // free
	Uptime  float64     `json:"uptime"`  // minutes
}

// tally counts sites, at most once per 5 minutes each, as the log does for single hosts.
type tally struct {
	n    map[string]int
	last map[string]int64
}

func (c *tally) add(host string, t int64) {
	site, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		site = host
	}
	if _, known := c.n[site]; !known && len(c.n) >= 5000 { // junk names must not fill the memory
		return
	}
	if slot := t/300 + 1; c.last[site] != slot {
		c.last[site] = slot
		c.n[site]++
	}
}

func (c *tally) top() (out []siteCount, sum int) {
	out = []siteCount{}
	for s, n := range c.n {
		out = append(out, siteCount{s, n})
		sum += n
	}
	slices.SortFunc(out, func(a, b siteCount) int { return cmp.Or(b.N-a.N, strings.Compare(a.Site, b.Site)) })
	return out[:min(len(out), 15)], sum
}

func buildStats(days int) stats {
	at := now()
	y, mo, d := at.Date()
	midnight := func(back int) time.Time { return time.Date(y, mo, d-back, 0, 0, 0, 0, at.Location()) }
	from, until := midnight(days-1), midnight(-1)
	s := stats{Days: days, From: from.Unix(), Until: until.Unix(), Step: 600}
	if days > 1 {
		s.Step = int64(days) * 600
	}
	if have := statsDays(); len(have) > 0 {
		s.Since = have[0]
	}
	points := int((s.Until - s.From + s.Step - 1) / s.Step)
	sums, counts, temps := make([][4]float64, points), make([]float64, points), make([]float64, points)
	opened, blocked := &tally{map[string]int{}, map[string]int64{}}, &tally{map[string]int{}, map[string]int64{}}
	today := at.Format(time.DateOnly)
	for back := days - 1; back >= 0; back-- {
		day := midnight(back).Format(time.DateOnly)
		var hourly [24]float64
		total, last := 0.0, sample{}
		for _, v := range readSamples(day) {
			// More than the time that went by is from before statistics existed: its hour is not known.
			gap := 120.0
			if last.t > 0 {
				gap = float64(v.t - last.t)
			}
			hourly[time.Unix(v.t, 0).In(at.Location()).Hour()] += max(0, min(v.used-last.used, gap)) / 60
			total, last = max(total, v.used/60), v
			if i := (v.t - s.From) / s.Step; i >= 0 && i < int64(points) {
				counts[i]++
				for k, x := range []float64{v.cpu, v.mem, v.net} {
					sums[i][k] += x
				}
				if v.temp > 0 {
					sums[i][3] += v.temp
					temps[i]++
				}
			}
		}
		if day == today { // includes the last minute
			total = max(total, usedToday(day)/60)
		}
		s.Total += total
		known := s.Since != "" && day >= s.Since || total > 0
		if days == 1 {
			for h, m := range hourly {
				s.Screen = append(s.Screen, value(min(m, 60), known && h <= at.Hour()))
			}
		} else {
			s.Screen = append(s.Screen, value(total, known))
		}
		eachVisit(day, func(v visit) {
			if v.ok {
				opened.add(v.host, v.t)
			} else {
				blocked.add(v.host, v.t)
			}
		})
	}
	for i, n := range counts {
		s.CPU = append(s.CPU, value(sums[i][0]/n, n > 0))
		s.Mem = append(s.Mem, value(sums[i][1]/n, n > 0))
		s.Net = append(s.Net, value(sums[i][2]/n, n > 0))
		s.Temp = append(s.Temp, value(sums[i][3]/temps[i], temps[i] > 0))
	}
	s.Total = math.Round(s.Total)
	s.Opened, _ = opened.top()
	s.Sites = len(opened.n)
	s.Blocked, s.Tries = blocked.top()
	var fs syscall.Statfs_t
	if syscall.Statfs(varDir, &fs) == nil && fs.Blocks > 0 {
		s.Disk = math.Round(100 * (1 - float64(fs.Bavail)/float64(fs.Blocks)))
		s.DiskGB = math.Round(float64(fs.Bavail) * float64(fs.Bsize) / 1e9)
	}
	up, _, _ := strings.Cut(firstLine(procDir, "uptime"), " ")
	secs, _ := strconv.ParseFloat(up, 64)
	s.Uptime = math.Round(secs / 60)
	return s
}

func value(v float64, known bool) *float64 {
	if !known {
		return nil
	}
	v = math.Round(v*10) / 10
	return &v
}

// eachVisit goes through the activity log of one day.
func eachVisit(day string, fn func(visit)) {
	f, err := os.Open(logPath(day))
	if err != nil {
		return
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		p := strings.Split(sc.Text(), " ")
		if len(p) != 3 || (p[1] != "A" && p[1] != "B") || !validHost(p[2]) {
			continue
		}
		if t, err := strconv.ParseInt(p[0], 10, 64); err == nil {
			fn(visit{t, p[1] == "A", p[2]})
		}
	}
}
