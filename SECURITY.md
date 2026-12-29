# Security

## Reporting a vulnerability

Report it privately through GitHub: **Security → Report a vulnerability** on this repository. Do not open a public
issue. Only the latest release is supported; fixes go into a new release.

## What elaine is, and what it trusts

Elaine shows the state of an organization's GitHub repositories: what their manifests declare, their vulnerable and
outdated dependencies, the container images they run. `sync` and `scan` run on a machine with a GitHub token and the
build tools; `serve` runs on a server, receives the results by push and shows them to the employees behind a Google
login. This document is about `serve`.

**The repositories are trusted.** Their content, `elaine.yaml` included, is written by the organization's own
developers: elaine reports what a manifest declares (stewards, tiers, compliance answers) and does not verify it. The
manifests repository (`manifests_repository`, by default `elaine-<organization>-manifests`) is trusted the same way:
whoever writes to it declares the manifest of every repository that has none of its own. A manifest decides more than
what is shown: a lifecycle of `prototype` or `end-of-life` takes the repository out of the alert mails, and a manifest
on a fork makes it scanned, while the dependencies of a fork without one are not scanned at all, so their
vulnerabilities are unknown to elaine. What that trust covers on `serve`: manifest text, names, descriptions, dependency
names and scanner output are shown to every employee and sent in the alert mails, always as text (template text nodes,
`textContent` for the logs, escaped in the mails), so an author can mislead but cannot inject markup.

## What `serve` holds

- **In `data_dir`**: `stats.json`, for every repository of the organization, private ones included: name,
  description, GitHub URL, dates, flags, the whole manifest (stewards, domains, environments, compliance answers,
  sensitivity), paths of configuration files, container images run and built on, vulnerable and outdated dependencies, pinned
  Ansible collections (without the credentials a git address may carry), the names of the files with a private key or a
  Terraform secret in clear, so where to look for whoever can also read the repository, and its latest deploys: the
  addresses of the servers, the commit on each, when it was deployed and the name of who did; `images.json`,
  the vulnerabilities of each image; `last-push.json`, what the last push brought that the one before it did not have
  (repository and image names, packages, versions, advisories) and when it arrived; `stats/logs/<repo>/<scanner>.log`,
  the raw output of the build tools on the scanning machine. Elaine writes them readable only by its own user (files
  0600, directories 0700); `data_dir` itself is left to the deployment.
- **In `elaine.conf.json`**: the OAuth client secret, the push token, and, if the same file serves for scanning, the
  GitHub token and the logins of the container registries (`registries`). Elaine refuses to start when every user of the machine can read it.
- **In the key file of the GitHub App**, when `sync` signs in as one (`github_app`): refused the same way when every
  user can read it. The token it obtains lives one hour and stays in memory.
- **In memory**: the key that signs the sessions, new at every start.
- **Not held**: source code, what the files with a committed secret hold, the list of dependencies checked against OSV
  (kept on the scanning machine), any list of users (only the names of who deploys, as git has them) or record of page views. A session is only a signed email and expiry in the
  browser, with the first and last name when `login.keep_claims` keeps them.

## Who can do what

| Who | Can | Cannot, or only within these bounds |
| --- | --- | --- |
| Anyone on the internet | reach `/favicon.svg`, `/login`, `/oidc/callback`, `/logout` and `PUT /api/snapshot` | read any page or data: everything else needs the login. Make the server read a push body: the token is checked first, and a refused push is logged |
| An employee signed in and accepted by `login.allow` | read everything above, for every repository, private ones included, and every scanner log: there are no roles | change anything: the dashboard has no write operation |
| Whoever holds the push token, the scanning machine | replace everything the dashboard shows and every log; decide what the alert mails say and whether they are sent | read back what the server holds; write outside `data_dir` (log names are checked); push more than 16 MB gzipped or 256 MB unzipped; link a repository outside `https://github.com/<organization>/`; mail more than 200 entries at once; sign in |
| A repository author | write any manifest, which elaine shows as declared; push a tag under `deploy/` with any date, name and hosts, which elaine shows as a deploy | inject markup in the pages or the mails |
| Whoever can write to the manifests repository, or create `elaine-<organization>-manifests` when no such repository exists yet | declare the manifest of every repository that has none of its own | replace the `elaine.yaml` of a repository, which always wins; hide that a manifest is declared centrally: the repository page says so; inject markup: the content is shown as text like any manifest |
| The reverse proxy | see in clear the session cookies, the push token and all data; it ends TLS | (it is trusted: `serve` speaks plain HTTP, trusts no forwarded header, and builds the login redirect from `public_url`) |
| The OIDC identity provider | sign in whoever controls an account whose claims satisfy `login.allow` | sign in an account that fails `login.allow`, or fails `iss`, `aud`, `azp`, `exp`, `nbf`, `sub`, or `nonce` checks |
| The mail relay, and the mailbox | read the repository names with their tier, exposure and stewards, the dependency and image names with their advisories, the names of the files with a new committed secret, the count of shipped vulnerabilities, and the address of the dashboard | (STARTTLS with a verified certificate is required, except to a relay on loopback; the relay takes the mail without credentials, by the address of the server) |
| Other users of the server | reach the loopback port, where the same login and token apply | read the data or the settings, given the modes above |

The pages load nothing from elsewhere: the two script libraries (`ftl` and `httpc`) are built into the binary, pinned
by their hash; the three fonts (Space Grotesk, Inter and JetBrains Mono, under the SIL Open Font License,
taken from Google Fonts) are built into the binary too. Every page carries a Content-Security-Policy that runs only the site's own scripts
and, by their hash, the inline scripts of that very page, and takes fonts only from the site; every response says
`nosniff` and sends no referrer; the API is never cached; the pages cannot be framed.

## The login

Handled by [`oidc-login`](https://github.com/optionfactory/oidc-login/blob/master/SECURITY.md): authorization code flow
with PKCE (`S256`), 128-bit `state` and 128-bit `nonce` sealed in a single `__Host-elaine_login` cookie (up to 4
concurrent attempts, `Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax`, 10 minutes). The ID token comes straight from the
provider's token endpoint over TLS (`webpki-roots`, no redirects, 256 KiB cap), so its signature is not checked (OpenID
Connect Core 1.0, 3.1.3.7); its issuer, audience, `azp`, expiry, `nbf`, subject, `nonce`, and the fail-closed CEL
`login.allow` expression are. The session is a cookie (`__Host-elaine_session`, `HttpOnly`, `Secure`, `SameSite=Lax`)
holding the user identity and expiry, signed with HMAC-SHA256 under a separate domain prefix and checked before it is
read. After the login, the browser goes back only to a path of this site. Sign-ins and refused logins are logged with
the user identity; no token or secret is ever logged.

## Known limits

- **No roles, no per-repository access**: one login sees everything, private repositories included.
- **Sessions cannot be revoked** before their 12 hours, except by restarting `serve`; signing out clears the cookie in
  that browser only, and `/logout` is a plain link.
- **The push token is a single shared secret** without expiry; rotating it means changing both settings files.
- **No history**: a push replaces everything, and the alerts compare only with the previous push, so the token holder
  can hide a vulnerability from the next alert by pushing once without it. The first push after a loss of data sends
  no mail. One exception: what the last push brought over the one before it stays in `last-push.json` until the next
  push, for the attention page; the token holder decides it as much as the rest.
- **A manifest can take its repository out of the mails**: one that declares the lifecycle `prototype` or
  `end-of-life` is left out of the alert mails, and elaine does not verify the declaration. The repository stays on
  the dashboard, with the lifecycle it declares.
- **No rate limit, no timeouts** inside `serve`: they are the reverse proxy's job, as are TLS and HSTS. The proxy must
  allow bodies of up to 16 MB on `/api/snapshot` only.
- **Without `login`**, the dashboard is open to whoever reaches its port.
- **The scanning machine** runs the build tools of every repository with the GitHub token at hand; its sandbox is
  outside the scope of this document. With a GitHub App only `sync` reads the key, and `sync` runs no build tool: a
  deployment can keep the key away from `scan` (another user, or a container without it).
