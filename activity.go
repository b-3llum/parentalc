package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The activity log: one small file per day, with site names only.

type visit struct {
	t    int64
	ok   bool
	host string
}

type logRow struct {
	Host  string `json:"host"`
	OK    bool   `json:"ok"`
	First string `json:"first"`
	Last  string `json:"last"`
	last  int64
}

var logName = regexp.MustCompile(`^log-(\d{4}-\d\d-\d\d)\.txt$`)

func logPath(day string) string { return filepath.Join(proxyDir, "log-"+day+".txt") }

// logDays lists the days on record, latest first.
func logDays() []string {
	days := []string{}
	entries, _ := os.ReadDir(proxyDir)
	for _, e := range entries {
		if m := logName.FindStringSubmatch(e.Name()); m != nil {
			days = append(days, m[1])
		}
	}
	slices.Sort(days)
	slices.Reverse(days)
	return days
}

func pruneLog(today time.Time) {
	oldest := today.AddDate(0, 0, -keepDays).Format(time.DateOnly)
	for _, day := range logDays() {
		if day <= oldest {
			os.Remove(logPath(day))
		}
	}
}

func writeLog(visits []visit, today time.Time) error {
	f, err := os.OpenFile(logPath(today.Format(time.DateOnly)), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, v := range visits {
		// Junk names must not fill the disk, nor crowd out the approved sites.
		kind, limit := "B", int64(4<<20)
		if v.ok {
			kind, limit = "A", 20<<20
		}
		if info.Size() < limit {
			fmt.Fprintf(&b, "%d %s %s\n", v.t, kind, v.host)
		}
	}
	_, err = f.WriteString(b.String())
	return err
}

// readLog lists the sites seen on one day, latest first.
func readLog(day string) []logRow {
	rows := []logRow{}
	if !slices.Contains(logDays(), day) {
		return rows
	}
	index := map[visit]int{}
	eachVisit(day, func(v visit) {
		clock, key := time.Unix(v.t, 0).Format("15:04"), visit{ok: v.ok, host: v.host}
		i, known := index[key]
		if !known {
			i = len(rows)
			index[key] = i
			rows = append(rows, logRow{Host: v.host, OK: v.ok, First: clock})
		}
		rows[i].Last, rows[i].last = clock, v.t
	})
	slices.SortStableFunc(rows, func(a, b logRow) int { return int(b.last - a.last) })
	return rows[:min(len(rows), 500)]
}
