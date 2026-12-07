# Bulwark

Watch and learn web traffic on cPanel and DirectAdmin servers.

This version is **Bulwark core + Vigil**, and it **only watches**:
- it never blocks or bans anything
- it never changes a firewall, CSF, Imunify or a web server setting
- it only reads the web logs and labels what it sees

| Plugin | What it does | Licence |
|---|---|---|
| **Vigil** | Sorts traffic into Bad, To check and Normal. You train it with Bad/Good | Free |
| **Seal mode** (inside Vigil) | Learns what a server normally does, then flags anything new as "would block" | Licence |
| Guard, Kicks | Not in this version | Licence |

## Check a server first (read-only)

```bash
cd /root
curl -fsSL -o tools.tar.gz https://github.com/HanifPaan/tools/archive/refs/heads/main.tar.gz
tar -xzf tools.tar.gz && cd tools-main/bulwark
python3 bulwark.py check
```

`check` changes nothing. It shows the OS, the panel, the web servers, the log folder, the log format, whether real visitor IPs are in the logs (or hidden by a proxy, Cloudflare or SafeLine), Python and disk. It ends with **OK to install** or a list of what is missing.

## Install

```bash
bash install.sh
```

The installer:
1. runs the check above and stops if it is not OK
2. copies Bulwark to `/usr/local/bulwark` and adds the `bulwark` command
3. starts two services at the lowest priority:
   - `bulwark-vigil` (Nice 19, idle disk priority, memory limit 400 MB)
   - `bulwark-gui`, the web page
4. prints the web page address and the login, which is shown once

It does **not** open a port in the firewall. If the web page does not open, open the GUI port (default 6190) yourself, for your office IPs only.

## Web page

`https://SERVER_IP:6190`

- Only IPs listed in `/etc/bulwark/gui.allow` can open it. Everyone else gets a closed connection. The office IPs are added at install.
- **Every change** (Train, whitelist, Seal mode, plugins) asks for the password, then stays unlocked for 15 minutes.
- Click your initials (top right) to sign out.

## Commands

```
bulwark check                 read-only: what this server runs, OK to install?
bulwark status                running? what it reads, last 24 hours
bulwark why 203.0.113.10      why an IP was labelled
bulwark profile 203.0.113.10  everything an IP did today (reads the web logs, low priority)
bulwark top                   most labelled visitors, open "to check" items
bulwark whitelist add 203.0.113.10 office VPN
bulwark whitelist del 203.0.113.10
bulwark passwd                change the web page login
bulwark gui-allow list         IPs that can open the web page
bulwark gui-allow 203.0.113.10
bulwark gui-deny 203.0.113.10
bulwark licence install licence.json licence.sig
bulwark update
bulwark uninstall
```

## How Bulwark learns the server

Nothing is hardcoded. At start, and again every hour, Bulwark looks at:
- the panel: cPanel or DirectAdmin
- which web servers are running: Apache, LiteSpeed or nginx
- what answers on port 443: cPanel nginx, or SafeLine in front

It then reads the right logs:

| Server | Logs read |
|---|---|
| cPanel, Apache or LiteSpeed | `/usr/local/apache/domlogs` (the link is followed), both top level and the user folders |
| cPanel nginx in front | `/var/log/nginx/domains` |
| DirectAdmin | `/var/log/httpd/domains/*.log` |
| SafeLine in front | `/data/safeline/logs/nginx/safeline/accesslog_1`, which has the real visitor IPs |

If the web server changes (for example Apache to LiteSpeed, or nginx or SafeLine added), Bulwark switches to the new logs by itself and writes it on the Logs page. If one internal IP or Cloudflare shows on most lines, it warns that real visitor IPs are hidden.

Only new lines are read. A log seen for the first time starts at its end, and cPanel log rotation is followed.

## What Vigil labels

| Label | Meaning |
|---|---|
| **Bad** | Obvious attack: hacker tools, commands in links, path tricks, database attacks, script in links, shell files, many different secret files from one IP |
| **To check** | 50/50: one or two secret files, password guessing, page grabbing (fast, many different pages, no images or CSS), uploads from admin areas |
| **Normal** | Everything else. Counted only, not stored |

Real-user signs lower the danger %:
- logged in to WordPress, Joomla, n8n or an admin area
- loads images and CSS

A dashboard polling the same few links fast is **not** page grabbing.

Office IPs (`OFFICE_IPS` in `/etc/bulwark/bulwark.conf`) are never labelled and never logged. Whitelisted IPs are never labelled To check.

### Training

In **To check**, each item shows Danger %, What we saw, Where (website, folder, page) and **Check it yourself** (a simple `grep IP logfile` with a Copy button). Train it:

**Mark as** Bad / Good → **Where** This server / This site → **For** This behaviour / This IP → **Train**

Training is saved on this server and used from then on. It is never shared from a click.

### Seal mode (licence)

For a server that runs a fixed system, and best on a **newly set up server**:
1. **Learn:** use the server normally. Everything done is saved as patterns, like `/post/{n}/` or `/assets/*`.
2. **Review:** remove anything that should not be allowed.
3. **Seal:** from now on, anything not learned shows as **Would block** in History. Nothing is blocked.

**Re-learn** and **Turn off** are on the same page.

## Files

| Path | What |
|---|---|
| `/etc/bulwark/bulwark.conf` | settings (restart the services after a change) |
| `/etc/bulwark/gui.allow` | IPs that may open the web page |
| `/var/lib/bulwark/bulwark.db` | labels, training, history (kept 45 days) |
| `/var/lib/bulwark/profile.json` | what Bulwark learned about the server |
| `/var/log/bulwark/vigil.log` | Bulwark's own activity log (kept 45 days) |

## Licence

Licences are signed with your own key and checked with `openssl`. Make the key and the licences on your own machine with `tools/bulwark-licence`:
- `keygen` once
- `sign SERVER_IP` for each server

Put only the **public** key in `keys/licence_pub.pem`. Never commit the private key.

Without a valid licence, licensed parts only show: *This server is not licensed. Contact your administrator.*

## Remove

```bash
bulwark uninstall
```

Bulwark never changed a firewall or web server setting, so there is nothing else to undo.
