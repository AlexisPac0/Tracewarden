# Web attacks

For the alerts TW-SVC-001, TW-SVC-002, TW-SVC-009 and TW-SVC-010.

## What happened

| Alert | What Tracewarden saw | What to think |
| --- | --- | --- |
| TW-SVC-001 | 5 requests that look like attacks from one address in 10 minutes | On the internet, every site gets this every day. Nothing to do if your programs are up to date |
| TW-SVC-002 | 30 pages that do not exist asked for by one address in a minute | Someone tries names from a list. Or a page of yours is broken: look at the paths |
| TW-SVC-009 | `/.env`, `/.git/config`, a dump… and the server **gave it** | **Take it as stolen.** See below |
| TW-SVC-010 | A path that leaves the folder of the site, or a page known as a web shell, answered with 200 | **Someone may have a way in.** See below |

If the server is only on your own network, even TW-SVC-001 is not normal: the address is a machine you know.

**A secret file was served (TW-SVC-009):**

1. Ask for it yourself: `curl -i http://localhost/.env`. If you get the home page, the site answers anything this way:
   a false alarm.
2. Otherwise, block it now (see *How to defend*), then **change every password and key in it**. Taking the file away
   is not enough: it was read.
3. See who else read it: `sudo grep -h '/\.env' /var/log/nginx/access.log* | grep '" 200 '`.

**An attack seems to have worked (TW-SVC-010):**

1. Look at the file, without running it: `sudo less /var/www/…/name.php`. A web shell is often one line with `eval`,
   `system` or `base64_decode`.
2. If it is one, take the server off the network, and keep a copy of the logs.
3. Look for what was left: `sudo find /var/www -name '*.php' -mtime -7`, then `tracewarden learn persistence`.
4. Put the site back from a copy made before. You cannot be sure of cleaning it by hand.

## How the attack works

Programs go through all the addresses of the internet and send the same requests to each. They do not know your site:
they look for one mistake, everywhere ([T1595](https://attack.mitre.org/techniques/T1595/)). The alert names what the
requests look like:

| Sign | Example | What it is after |
| --- | --- | --- |
| `secret_file` | `/.env` | Passwords of the database, keys of a cloud account |
| `path_traversal` | `/cgi-bin/.%2e/.%2e/etc/passwd` | Files outside the site. Apache 2.4.49 let this one through (CVE-2021-41773) |
| `file_inclusion` | `/?page=../../etc/passwd` | The same, through a page that opens the file it is told to |
| `sql_injection` | `/?id=1 union select …` | The database, through a page that puts what it gets into its query |
| `code_injection` | `${jndi:ldap://…}` | To run a program on the server. This one is Log4Shell (CVE-2021-44228) |
| `cross_site_scripting` | `/?q=<script>…` | The session of another visitor |
| `web_shell` | `/uploads/c99.php` | A page that runs commands, left by someone else |
| `scanner` | user agent `sqlmap` | A tool that says its name |

When one works ([T1190](https://attack.mitre.org/techniques/T1190/)), what comes next is often a **web shell**
([T1505.003](https://attack.mitre.org/techniques/T1505/003/)): a page of a few lines that runs what it is sent, to come
back whenever they like.

## How to defend

- **Update**, the site and its plugins as much as the server. Most of these requests are for flaws fixed long ago.
- **Keep secrets out of the folder that is served.** With Laravel, Symfony or Node, only `public/` or `dist/` should be.
- **Refuse hidden files.** In nginx:

  ```nginx
  location ~ /\.(?!well-known) { deny all; }
  ```

  In Apache: `RedirectMatch 404 "/\.(?!well-known)"`.
- **Run nothing in the folder of uploads.** In nginx: `location ^~ /uploads/ { }`, which no rule for PHP then takes.
- **In your code**: queries with parameters, never made by joining texts; no file opened by a name that comes from the
  request.

**What Tracewarden does:** it reads the access log each second, undoes the ways a request can be spelled, and says what
it looks like. It keeps the requests that matter, with their address.

**What it does not see:** what is sent in the body of a request, since the log does not have it; an attack written with
care, that looks like nothing known; programs that do not write such a log. It blocks nothing yet.

## Try it in a lab

On your own server only:

1. `for i in 1 2 3 4 5; do curl -s -o /dev/null "http://localhost/?id=1+union+select+$i"; done`
2. `tracewarden watch` shows TW-SVC-001 within a few seconds.
3. For TW-SVC-009, with a file that holds nothing: `echo test | sudo tee /var/www/html/.env`, then
   `curl http://localhost/.env`. Remove it at once: `sudo rm /var/www/html/.env`. The folder is `/usr/share/nginx/html`
   for nginx on Fedora.

## Go further

- [OWASP Top Ten](https://owasp.org/www-project-top-ten/), the flaws behind most of these attacks
- [PortSwigger Web Security Academy](https://portswigger.net/web-security), free labs to learn each of them
- [MITRE ATT&CK T1190, Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
