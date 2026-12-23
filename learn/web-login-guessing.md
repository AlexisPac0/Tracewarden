# Guessing the password of a site

For the alert TW-SVC-011.

## What happened

One address failed to log in to a web site 10 times in 2 minutes. Tracewarden counts:

- the answers `401`, from any page;
- the answers `403`, `422` and `429` to a form sent to a page named `login`, `signin`, `auth` or `session`;
- for WordPress, `wp-login.php` shown again after a form was sent: that is how it says no.

The alert lists the pages. To see whether the last try worked:

```sh
sudo grep 'ADDRESS' /var/log/nginx/access.log | grep -i login | tail
```

For WordPress, a `302` after many `200` is a login that **worked**. For other sites, look at the list of logins they
keep. If one worked and it was not you:

1. Change the password, and end the open sessions: most sites have a button for that.
2. Look at the accounts, for one you do not know with all the rights.
3. If the account could add plugins or files, see `tracewarden learn web-attacks`: a web shell is the next step.

**It may also be yours**: a phone or a program that still has an old password insists too. The address says who.

## How the attack works

A program sends the form again and again with other passwords.

- **Guessing** ([T1110.001](https://attack.mitre.org/techniques/T1110/001/)): the most common passwords, on `admin`.
- **Credential stuffing** ([T1110.004](https://attack.mitre.org/techniques/T1110/004/)): names and passwords stolen from
  another site. It works each time someone uses the same one twice.

WordPress is a favourite: it is everywhere, its login page has the same address on each site, and by default it lets
anyone try as often as they like.

## How to defend

- **A second factor** for every account that can change something. It stops both.
- **A password used nowhere else**, made by a password manager.
- **A limit on tries.** In nginx, one a second for each address:

  ```nginx
  limit_req_zone $binary_remote_addr zone=login:10m rate=1r/s;    # in http { }
  location = /wp-login.php { limit_req zone=login burst=5; … }    # with what you have for PHP
  ```

- **Do not show it to everyone**: an administration page open to your own network, or behind a VPN, gets no tries.

**What Tracewarden does:** it counts the failures of each address, and of each /64 network in IPv6.

**What it does not see:** a site that answers a wrong password with `200` and a message, WordPress apart; tries spread
over many addresses; `xmlrpc.php` of WordPress, where one request can hold hundreds. It does not know the names that were
tried: they are in the body of the request.

## Try it in a lab

On your own server only, with nginx and a page behind a password:

1. Any page that answers `401` will do. For example, in a `server { }` of nginx: `location = /tw-test { return 401; }`,
   then `sudo systemctl reload nginx`.
2. `for i in $(seq 10); do curl -s -o /dev/null http://localhost/tw-test; done`
3. `tracewarden watch` shows TW-SVC-011. Then remove the line and reload nginx.

## Go further

- [OWASP, Credential stuffing](https://owasp.org/www-community/attacks/Credential_stuffing)
- [MITRE ATT&CK T1110, Brute Force](https://attack.mitre.org/techniques/T1110/)
