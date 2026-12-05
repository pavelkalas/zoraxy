![Zoraxy](./img/title.png)

# Zoraxy Enterprise

**A community-maintained fork of Zoraxy, the general-purpose reverse proxy and network gateway.**

> **Project and authorship:** This repository is a fork of [Zoraxy](https://github.com/tobychui/zoraxy), originally created by **Toby Chui**. It is not the official upstream project. The upstream project and its original author remain credited; this fork adds the features described below.

## What's new in this fork

- **Active Directory and LDAP realms** — configure multiple directory servers, including LDAP, LDAPS, and StartTLS connections. Choose a default login realm and select a realm for each protected HTTP proxy.
- **Safer directory account management** — sync directory users, explicitly link them to existing Zoraxy accounts by stable directory identity, or provision new accounts. Newly provisioned accounts have no permissions until an administrator assigns them.
- **Group-based access rules** — set an allowed group for a realm and optionally require an additional direct group membership for an individual proxy.
- **Per-proxy DDoS protection** — configure request thresholds and detection windows; automatically enable Under Attack protection, set an automatic unblock duration or unblock manually, and optionally send alerts through ntfy.sh. Defaults are 1,200 requests per 60 seconds and a 10-minute block.
- **Improved dashboard and traffic view** — quick-action tiles, clearer proxy management, and traffic statistics that can be filtered to a specific site or domain pattern.
- **Updated sign-in experience** — a redesigned login page shows the Zoraxy Enterprise identity and lets users select an available authentication realm.

## Features

Zoraxy provides a web-based interface for managing reverse-proxy and network-gateway services, including:

- HTTP/2 reverse proxying, virtual directories, WebSockets, alias hostnames, custom headers, and load balancing.
- Redirection rules, TCP/UDP stream proxying, and host-based routing.
- TLS certificate management, ACME auto-renewal, SNI/SAN certificates, and DNS challenges through supported providers.
- IP and country-based allow/deny lists, uptime monitoring, traffic statistics, and configurable logging.
- User and permission management, LDAP/AD, Basic Auth, Forward Auth, OAuth2, and reCAPTCHA integrations.
- DNS, network, and system utilities, including CIDR conversion, mDNS discovery, Wake-on-LAN, and IP/port scanning.
- A plugin system and web-based SSH client for supported Linux systems.
- Standalone administration, optional external permission management, SMTP password-reset configuration, and dark theme.

For upstream project details and documentation, see the [Zoraxy wiki](https://github.com/tobychui/Zoraxy/wiki). Fork-specific behavior is documented in this README and in the relevant settings pages.

The original project also provides a [getting-started guide](https://github.com/tobychui/zoraxy/wiki/Getting-Started), [FAQ](https://github.com/tobychui/zoraxy/wiki/FAQ---Frequently-Asked-Questions), and [screenshots](https://github.com/tobychui/zoraxy/wiki/Screenshots). An experimental [Nginx-to-Zoraxy configuration converter](https://zoraxy.aroz.org/nginx2zoraxy.html) is available separately.

## Quick start

### Build from source

The Go toolchain version must meet the requirement declared in [`src/go.mod`](./src/go.mod) (currently Go 1.26.10 or newer).

```powershell
git clone https://github.com/pavelkalas/zoraxy.git
cd zoraxy\src
go build
.\zoraxy.exe -port=:8000
```

On Linux or macOS, run the generated binary as `./zoraxy -port=:8000`. Open `http://localhost:8000` and follow the first-run setup.

Use `go run . -h` (or `.\zoraxy.exe -h` after building) to see the available command-line options. Avoid exposing the management interface directly to the public internet; restrict access with a firewall or a trusted network.

### Docker

See the [Docker guide](./docker/README.md) for container setup and deployment options.

### Releases

Check this repository's [Releases](https://github.com/pavelkalas/zoraxy/releases) for fork builds, if published. Binaries from the [upstream Zoraxy releases](https://github.com/tobychui/zoraxy/releases) may not include the fork-specific features described here.

## Active Directory and LDAP

1. Open **Realms** in the global navigation and add a directory realm. Configure its LDAP URL, Base DN, user search filter, and optional service account.
2. Select the realm's allowed group. If left blank, the realm uses the default **Users** container behavior; a configured group requires direct group membership.
3. Optionally select a default login realm. This preselects the realm on the sign-in page; users can still choose another available realm.
4. To use directory authentication for a website, open that HTTP proxy's **Security** settings and select the realm. You can also require an additional direct group membership for that proxy.
5. Use the directory user sync and account-linking controls to associate directory identities with Zoraxy accounts.

Existing local accounts are not automatically linked based only on a matching username. Link them explicitly. New accounts provisioned from a directory start without permissions; an administrator must grant access. Use LDAPS or StartTLS where possible. Plain LDAP should only be used on a trusted network.

## DDoS protection

DDoS protection is configured separately for each HTTP proxy rule. Set the request limit and detection window, choose whether to enable Under Attack protection automatically, and configure automatic expiry or manual unblocking. ntfy.sh notifications can be enabled by providing a topic. The default threshold is 1,200 requests in 60 seconds, with a 600-second block duration.

These controls provide rate-based mitigation; they are not a substitute for upstream network-level DDoS protection.

## Web SSH

Web SSH supports Linux targets on `amd64` and `arm64`; `armv6` and `386` are experimental. Loopback connections are disabled by default. Only enable them for a trusted use case, using `-sshlb=true`.

The Global Area Network Controller is maintained separately as the [Zoraxy TNZC plugin](https://github.com/aroz-online/zoraxy-official-plugins/tree/main/src/ztnc).

## Security notes

- Keep the management interface on a trusted network and use strong administrator credentials.
- Prefer LDAPS or StartTLS for directory authentication. Avoid sending credentials over unencrypted LDAP on untrusted networks.
- Review realm and proxy group restrictions carefully. Realm-level and proxy-level group requirements are cumulative.
- Directory-provisioned accounts have no access until permissions are assigned by an administrator.
- Do not enable authentication bypass options such as `-noauth` on an internet-facing instance.

## Documentation and support

- [Fork issues](https://github.com/pavelkalas/zoraxy/issues)
- [Upstream Zoraxy wiki](https://github.com/tobychui/Zoraxy/wiki)
- [Upstream project repository](https://github.com/tobychui/zoraxy)

Please include the Zoraxy version, deployment method, relevant configuration details, and reproducible steps when reporting a problem. Do not publish passwords, tokens, private keys, or other sensitive configuration.
For security-sensitive reports, contact the maintainers privately rather than posting exploit details in a public issue.

## Credits and original authorship

This fork builds on the work of the original Zoraxy project. **Toby Chui is the original author and primary author of Zoraxy.** The upstream project's contributors and their work remain acknowledged; fork-specific changes do not replace or diminish that authorship.

- Original project: [tobychui/zoraxy](https://github.com/tobychui/zoraxy)
- Primary author: [Toby Chui](https://github.com/tobychui)
- Forward Auth: [James Elliott](https://github.com/james-d-elliott); legacy Authelia support: [7brend7](https://github.com/7brend7); legacy Authentik support: [JokerQyou](https://github.com/JokerQyou).
- OAuth2: [kjagosz](https://github.com/kjagosz); DNS challenge: [zen8841](https://github.com/zen8841).
- Docker container list: [eyerock](https://github.com/eyerock); change log: [Morethanevil](https://github.com/Morethanevil).
- Other upstream contributors: [contributors graph](https://github.com/tobychui/zoraxy/graphs/contributors).
- Original project support: [Toby Chui](https://paypal.me/tobychui); Docker compatibility sponsorship/maintenance: [PassiveLemon](https://github.com/PassiveLemon).

## License

This project is distributed under the **GNU Affero General Public License, version 3 (AGPL-3.0)**; see [`LICENSE`](./LICENSE).

In practical terms, the AGPL permits use, modification, and redistribution subject to its conditions. “Free software” refers to users' freedoms, not necessarily to price; the license does not prohibit charging for copies or services. When you distribute the software or a modified version, you must comply with the license's source-availability and notice requirements. In particular, section 13 requires operators who make a modified version available for remote interaction over a network to offer those users access to the corresponding source code. The license also disclaims warranties and limits liability.

This is a plain-language summary, not legal advice. Read the full [license text](./LICENSE) for the applicable terms.
