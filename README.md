# theycallmethreat.sh

```sh
#!/bin/live
# i love shell. so what?
# let me create my .sh files.
# they call it threat. i call it live.
```

Public indicators of scammers, cybercrime crews and state-sponsored hacking groups:
IPs, domains, URLs, hashes, emails, software, aliases and wallets. Every entry is
dated, sourced and defanged.

- **main**: `index.html`, the site written as a shell script
- **library**: `library/`, search, filter, copy and export (`.txt`, `.csv`, `.json`, `.sh`)
- **feeds**: `/feeds/*.txt`, `/feeds/all.csv`, `/feeds/threat.sh` (built on deploy)
- **data**: `data/threats.json`, the one file everything is generated from

> The library ships with **sample data** (documentation-only IPs, `.example` domains,
> hashes of harmless strings) so you can see how it works. Delete it before you go
> live. `./threat.sh check` warns as long as any sample entry is left.

## threat.sh

Everything is maintained with one script. It needs `bash` and `jq`; `serve` needs `python3`.

```sh
./threat.sh help                       # all commands
./threat.sh actor --name "RUSTY LANTERN" --kind crew --alias lantern-ops --alias RL-01
./threat.sh add --type domain --value bad-login.example --actor rusty-lantern \
                --confidence high --source "own observation" --tags phishing,kit
./threat.sh add                        # same thing, asks for what's missing
./threat.sh ls --type ip --kind state  # list, defanged (add --raw for raw values)
./threat.sh grep orchard               # search values, notes, tags, actors, aliases
./threat.sh retire TCT-0002            # mark inactive, last seen = today
./threat.sh check                      # validate before you push
./threat.sh serve                      # build into _site/ and open http://localhost:8080
./threat.sh defang https://bad.example/x   # hxxps://bad[.]example/x
```

`add` accepts defanged input (`198.51.100[.]23`, `hxxps://`) and stores it raw.
The website and the feeds defang or keep values raw as needed.

## Data format

`data/threats.json`:

```json
{
  "updated": "2026-12-14",
  "actors": [
    { "id": "null-orchard", "name": "NULL ORCHARD", "kind": "crew",
      "aliases": ["orchardops"], "origin": "unknown", "confidence": "medium",
      "summary": "…", "refs": ["https://…"] }
  ],
  "indicators": [
    { "id": "TCT-0009", "type": "ip", "value": "192.0.2.144", "actor": "null-orchard",
      "first_seen": "2026-10-20", "last_seen": "2026-12-09", "status": "active",
      "confidence": "high", "tags": ["exfil"], "note": "…", "source": "own observation" }
  ]
}
```

| field | values |
| --- | --- |
| `kind` | `state` (state-sponsored), `crew` (hacker / cybercrime groups), `scam` |
| `type` | `ip` (v4/v6, optional /cidr), `domain`, `url`, `hash` (md5/sha1/sha256), `email`, `software`, `alias`, `wallet` |
| `actor` | an actor `id`, or `null` for unattributed |
| `status` | `active`, `inactive`, `unknown`. Feeds leave `inactive` out |
| `confidence` | `low`, `medium`, `high` |
| dates | `YYYY-MM-DD`, UTC |

## Rules for what gets published

These are on the main page as `set -o …` lines, and they are what keeps the site defensible:

- **sourced**: every entry names where it came from: a link, or `own observation`.
- **dated**: first seen and last seen. Old infrastructure gets `retire`d, because IPs and domains change owners.
- **defanged** on the website by default.
- **no doxxing**: handles and aliases yes, real names of private people and any victim data no.
- **correctable**: wrong entries get fixed in public through issues.
- A shared IP, a hosting provider or a similar domain name alone is a lead, not an attribution.
  Say how sure you are with `confidence`, and say `state` only with evidence you can link.

## Deploy

GitHub Actions (`.github/workflows/pages.yml`) runs `./threat.sh check`, builds the
site with `./threat.sh build` (including the feeds) and deploys it to GitHub Pages
on every push to `main`. Pull requests only run the check and the build.

One-time setup:

1. Repository settings, **Pages**: set the source to **GitHub Actions**.
2. Same page, custom domain: `theycallmethreat.sh`, then enable **Enforce HTTPS** once the certificate is issued.
3. DNS at your registrar for the apex domain:
   - `A` records: `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153`
   - `AAAA` records: `2606:50c0:8000::153`, `2606:50c0:8001::153`, `2606:50c0:8002::153`, `2606:50c0:8003::153`
4. Verify the domain in your GitHub account settings (Pages, verified domains) so nobody else can claim it.

## License

Code: MIT (see `LICENSE`). Font: Martian Mono, SIL Open Font License (`assets/fonts/OFL.txt`).
