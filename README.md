# parentalc

Parental controls for a kid's Ubuntu PC that you can manage from your phone.

- **Only approved websites open.** Everything else is blocked, in every app, not just the browser.
- **The PC has opening hours.** 9:00 to 21:00 by default. Outside those hours the screen locks, and 5 minutes later your kid is logged out.
- **You control it from a web page.** Approve sites, give extra time, turn the internet off, or lock the PC.
- **Your kid can ask for a site.** Requests show up on your page and you approve them with one tap.
- **You can see what happens.** The names of sites opened or blocked are kept for 20 days, and so are screen time and how busy the PC was, as charts. You can also list the apps on the PC.
- **You can help from elsewhere,** if you turn it on: see the screen live, log in to your own desktop, or run commands.

It does not read messages, record keys, save screenshots, or see which pages are opened inside a site. Tell your kid it's there and why. Their "Ask for a website" page also says that site names, screen time and apps are visible to you.

> **Status:** early version. Every change is installed and tested automatically on Ubuntu 26.04, including the filter, firewall, lock and remote desktop. Stay near the PC the first time you set it up.

Inside the PC, the program is called `homeguard`. That's the name you'll see in commands.

## Before you start

You need:

- A PC with Ubuntu (made for 26.04 LTS with the standard desktop)
- **Two accounts on it:** an admin account for you, and a standard account for your kid
- About 20 minutes, sitting at the PC
- A free [Tailscale](https://tailscale.com) account, if you want to manage it when you're away

To check the accounts, open **Settings > System > Users**. "Administrator" must be on for you and off for your kid.

## Set it up

**1. Log in to your admin account** and download this project: green **Code** button, then **Download ZIP**. Extract it.

**2. Open a terminal in the extracted folder.** Right-click inside the folder and choose "Open in Terminal".

**3. Run the installer:**

```
sudo bash install.sh
```

It will ask for:

| Question | What to answer |
|---|---|
| Your password | The one for your admin account |
| Account name | Your kid's account, from the list it shows |
| Panel password | A new password of 10+ characters. You'll use it on your phone. Don't share it with your kid |
| Install Tailscale? | `y` if you want to manage the PC from elsewhere |
| Allow remote commands? | `y` if you want a terminal on the PC from elsewhere |
| Set up remote desktop? | `y` if you want to log in to your own desktop from elsewhere |

If you said yes to Tailscale, it shows a link. Open it and sign in with **your** account. It may show a second link asking you to turn on HTTPS or "Serve". Accept that too.

**4. Restart the PC.**

## Connect your phone

1. Install the Tailscale app and sign in with the same account.
2. On the PC, run `sudo tailscale serve status`. It shows an address that starts with `https://` and ends with `.ts.net`.
3. Open that address on your phone, enter the panel password, and add the page to your home screen.
4. On the [Tailscale machines page](https://login.tailscale.com/admin/machines), open the menu next to the PC and choose **Disable key expiry**. Otherwise you could lose access after a few months.

On the PC itself, the page is at <http://127.0.0.1:8787>, from the admin account only.

## Check that it works

Do this before you leave the PC.

- [ ] Your admin account still logs in and gets online
- [ ] In your kid's account, Wikipedia opens
- [ ] In your kid's account, a random site does not open
- [ ] Your page opens on your phone **with Wi-Fi off**
- [ ] "Lock now" locks your kid's screen, and their password is refused
- [ ] "Unlock" lets them back in
- [ ] The top of your page says "Protection running"

Then use your kid's account for a while. Sites often need a few helper addresses for images or logins, and those appear under "Blocked recently" so you can approve them.

## Day to day

| You want to | Do this |
|---|---|
| Allow a site | Type it under "Sites", or tap **Approve** on a request |
| Allow a group of sites | Switch it on under "Sites", "Groups of sites" |
| Let your kid translate pages | Switch on **Page translation (Firefox)** under "Sites", "Groups of sites" |
| Give more time | **+15 min**, **+30 min** or **+1 hour**. **Take back the extra time** cancels it |
| Open every website for a while | Internet, **All sites**, then pick how long. It ends by itself |
| Cut the internet but keep the PC usable | Internet, **Off** |
| Lock the PC now | **Lock now** |
| Say something on their screen | **Send a message to the screen** |
| End their session or turn the PC off | **Log out** or **Shut down**, then tap again |
| See screen time, top websites and how the PC is doing | "Activity", then **Today**, **7 days** or **20 days**. Slide a finger over a chart to read a value |
| See sites opened or blocked | "Activity", "All websites, by day" |
| See which apps are open or installed | "Activity", "Apps", then **Check now** |
| Get told about requests and blocked sites | "Settings", "Phone notifications", then subscribe in the [ntfy](https://ntfy.sh) app and tap **Send a test** |
| See the screen live | "Watch the screen", **Start watching**, then open the address in an RDP app |
| Change the hours or set a daily limit | "Settings", then **Save hours** |

Approving `example.com` also approves everything under it, like `games.example.com`.

Your kid opens **Ask for a website** from the apps menu to send a request. When you approve a site, a notification tells them, and it is listed on that page. They get a warning 15, 5 and 1 minutes before the PC locks.

**Unsaved work is lost** if the PC stays locked for 5 minutes, because your kid is then logged out. This also applies to **Lock now**, which gives no warning. Unlocking or giving extra time within those 5 minutes keeps everything open.

The daily limit counts all the time your kid's account is on screen, even if they locked the screen themselves. To stop the clock, they should log out or suspend the PC.

## Remote access

All of this goes through Tailscale. Nothing is opened to the internet or your home network. Protect your Tailscale account with two-step sign-in, because it opens the PC.

- **Watch your kid's screen.** View only, stops after an hour, and GNOME shows an icon in their top bar while you are connected. It runs inside their account, so they can turn it off.
- **Your own desktop.** Connect an RDP app to the PC's Tailscale address, port 3389, with the user and password the installer showed. Then log in with your admin account.
- **Commands.** Run `ssh your-admin-name@pc-name` from another device on your Tailscale account.

## If something goes wrong

**No site opens in your kid's account, even approved ones.** In their account, go to **Settings > Network > Proxy**, choose **Manual**, and set both HTTP and HTTPS to `127.0.0.1`, port `3128`.

**An approved site looks broken.** Approve the related addresses under "Blocked recently", then reload.

**PowerPoint, Word or OneDrive gets stuck loading.** Switch on **Microsoft 365** under "Sites", "Groups of sites". Approving `cloud.microsoft` alone is not enough. The bundle also opens Outlook, Teams and Microsoft's Copilot chat, which share those addresses.

**Everything is slow.** From your admin account, compare these two times. If only the second is slow, the filter is the cause:

```
curl -so /dev/null -w '%{time_total}\n' https://en.wikipedia.org/
curl -so /dev/null -w '%{time_total}\n' -x http://127.0.0.1:3128 https://en.wikipedia.org/
```

**Translating a page.** With the switch on, open the page in Firefox and choose **Translate page** in the **☰** menu. It is translated on the PC itself. Do not approve `translate.google.com`: it can open any website inside itself.

**An app hangs instead of saying "blocked".** It ignores the filter settings, so it can't get online at all. That's expected.

**Your phone can't open the page.** Check that the PC is on and online, and that Tailscale is connected on the phone.

**You forgot the panel password.** On the PC, run:

```
sudo homeguard passwd
sudo systemctl restart homeguard
```

**You want to check it from a terminal.** Run `sudo homeguard status`. Running `homeguard` alone lists the other commands.

## Update or remove it

To update, download the new version and run `sudo bash install.sh` again. Your settings are kept.

To remove it, which also unlocks your kid's account:

```
sudo bash install.sh uninstall
```

## Run the tests

```
go test ./...
```

## What it can't do

- It only covers this PC. Phones, tablets and consoles need their own controls.
- Anyone who can restart the PC can get around it from a USB stick or Ubuntu's recovery menu, which gives full access without a password. Set a BIOS password, turn off USB boot, and set a GRUB password or encrypt the disk.
- It limits one account. If your kid can log in to another account on the PC, that one is not limited.
- A technical user could smuggle small amounts of data out through name lookups (DNS).
- It checks the name of each site, not the encrypted traffic. Someone skilled could still reach another site hosted on the same servers as an approved one.
- It can't judge what's inside an approved site. Be careful with YouTube, games and anything with chat.

## License

[MIT](LICENSE)
