// Homeguard: allowlist internet filter and screen hours for one Ubuntu account.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

const help = `Homeguard: allowlist internet filter and screen hours for one Ubuntu account.

  homeguard status | pause | resume | lock | unlock | bonus [MIN]
  homeguard allow SITE | deny SITE | passwd
  homeguard open MIN | message TEXT | logout | testnotify
  homeguard watch | unwatch | desktop on|off

Used by the installer and the services:
  homeguard agent      root service: hours, firewall, control panel (127.0.0.1:8787)
  homeguard proxy      unprivileged service: the allowlist filter   (127.0.0.1:3128)
  homeguard firewall | init USER | unserve
`

func askPassword() (string, error) {
	if pw := os.Getenv("HG_PASSWORD"); pw != "" {
		return pw, nil
	}
	stdin := bufio.NewReader(os.Stdin)
	read := func(prompt string) (string, error) {
		fmt.Print(prompt)
		if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
			b, err := term.ReadPassword(fd)
			fmt.Println()
			return string(b), err
		}
		s, err := stdin.ReadString('\n')
		return strings.TrimRight(s, "\r\n"), err
	}
	for {
		pw, err := read("Panel password (10+ characters): ")
		if err != nil {
			return "", err
		}
		if len([]rune(pw)) < 10 {
			fmt.Println("Too short.")
			continue
		}
		again, err := read("Again: ")
		if err != nil {
			return "", err
		}
		if again == pw {
			return pw, nil
		}
		fmt.Println("They do not match.")
	}
}

// initialize sets up the limited account, keeping the settings of an earlier install.
func initialize(name string) error {
	for _, dir := range []string{etcDir, varDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if _, err := lookup(name); err != nil {
		return err
	}
	old, err := readJSON[config](configFile())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the settings in %s cannot be read: %w", configFile(), err)
	}
	password := old.Password
	if password == "" {
		pw, err := askPassword()
		if err != nil {
			return err
		}
		password = hashPassword(pw, nil)
	}
	unlock, err := lockStore()
	if err != nil {
		return err
	}
	defer unlock()
	cfg, err := readJSON[config](configFile())
	if err != nil {
		day := hours{"09:00", "21:00", 0}
		cfg = config{Week: day, Weekend: day, Sites: []string{}, Bundles: []string{"wikipedia", "search"}}
	}
	if cfg.User != "" && cfg.User != name { // let the old account back in; its lock state is not the new one's
		setExpired(cfg.User, false)
		if err := writeJSON(stateFile(), state{}, 0o600); err != nil {
			return err
		}
	}
	cfg.User, cfg.Password = name, password
	if err := writeJSON(configFile(), cfg, 0o600); err != nil {
		return err
	}
	st, _ := readJSON[state](stateFile())
	return publish(&cfg, &st)
}

func status() error {
	v, err := currentView()
	if err != nil {
		return err
	}
	left := v.Why
	if left == "" {
		left = fmt.Sprintf("%d min left", v.Left)
	}
	net := "on"
	if v.Paused {
		net = "off"
	}
	health := func(ok bool) string {
		if ok {
			return "ok"
		}
		return "NOT RUNNING"
	}
	fmt.Printf("%s: %s, used %d min, internet %s, filter %s, firewall %s\n", v.User, left, v.Used, net,
		health(v.Health["Filter"]), health(v.Health["Firewall"]))
	return nil
}

func command(cmd string, args []string) error {
	arg := ""
	if len(args) > 0 {
		arg = args[0]
	}
	then := func(a action) error {
		if err := act(a); err != nil {
			return err
		}
		return status()
	}
	switch cmd {
	case "agent":
		return runAgent()
	case "proxy":
		return runProxy()
	case "status":
		return status()
	case "pause", "resume":
		return then(action{Op: "pause", On: cmd == "pause"})
	case "lock", "unlock":
		return then(action{Op: "lock", On: cmd == "lock"})
	case "bonus":
		if arg == "" {
			arg = "30"
		}
		m, err := strconv.Atoi(arg)
		if err != nil {
			return errors.New("the minutes must be a number")
		}
		return then(action{Op: "bonus", Min: number(m)})
	case "open":
		m, err := strconv.Atoi(arg)
		if err != nil {
			return errors.New("the minutes must be a number (0 to stop)")
		}
		return then(action{Op: "open", Min: number(m)})
	case "message":
		return act(action{Op: cmd, Text: strings.Join(args, " ")})
	case "logout", "testnotify":
		return act(action{Op: cmd})
	case "allow", "deny":
		if arg != "" {
			return then(action{Op: cmd, Host: arg})
		}
	case "watch", "unwatch":
		if err := act(action{Op: "watch", On: cmd == "watch"}); err != nil {
			return err
		}
		v, err := currentView()
		if err == nil && v.Watch != nil {
			fmt.Printf("%s  user: %s  password: %s\n", v.Watch.Address, v.Watch.User, v.Watch.Password)
		} else if err == nil {
			fmt.Println("Off")
		}
		return err
	case "passwd":
		pw, err := askPassword()
		if err != nil {
			return err
		}
		hash := hashPassword(pw, nil)
		if err := withStore(func(cfg *config, _ *state) error { cfg.Password = hash; return nil }); err != nil {
			return err
		}
		fmt.Println("Changed. Run: sudo systemctl restart homeguard  (signs out every device)")
		return nil
	case "init":
		if arg != "" {
			return initialize(arg)
		}
	case "unserve":
		return unserve()
	case "firewall", "desktop":
		cfg, err := readJSON[config](configFile())
		if err != nil {
			return err
		}
		if cmd == "desktop" && arg != "on" && arg != "off" {
			fmt.Println(map[bool]string{true: "on", false: "off"}[cfg.Desktop])
			return nil
		}
		if cmd == "desktop" {
			err := withStore(func(c *config, _ *state) error { c.Desktop = arg == "on"; cfg = *c; return nil })
			if err != nil {
				return err
			}
		}
		return firewall(&cfg)
	}
	fmt.Print(help)
	return nil
}

func main() {
	cmd, args := "help", []string{}
	if len(os.Args) > 1 {
		cmd, args = os.Args[1], os.Args[2:]
	}
	if err := command(cmd, args); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
