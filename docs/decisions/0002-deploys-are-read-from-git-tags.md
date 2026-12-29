# 2. Deploys are read from git tags

Status: accepted, 2026-12-29

## Context

Nothing said which commit runs in which environment: the manifest declares the environments of a repository, not what
was deployed there. The callback `optionfactory.services.deploy` of the Ansible collection `optionfactory.services`,
from 5.4.0, leaves an annotated tag `deploy/[<scope>/]<environment>/<timestamp>` on the commit of every successful
deploy, with the hosts and the options of the run in its message.

Rejected:

- **A call from the deploy to elaine.** It needs a write API, a credential on every machine that deploys, and elaine
  running at that moment; what was lost would not come back.
- **The deployments API of GitHub.** It needs a token with write access on every machine that deploys, where pushing a
  tag needs only the access to git that whoever deploys has already.
- **Asking the servers.** Elaine would need access to all of them.
- **Parsing the tags in `scan`.** The distance from the default branch must be asked to GitHub for the latest deploys,
  so they must be known in `sync`, the only command that calls it.

## Decision

`sync` reads the tags under `deploy/` of every repository not archived, keeps the latest deploy of each host in each
scope and environment, and asks GitHub how far its commit is from the default branch. It saves them in
`data/deploys.json`, apart from the metadata of the repositories, which is written only when an archive is downloaded.
`scan` copies them into the results of every repository, unchanged ones included.

The tags `deploy/<scope>/<environment>/YYYY-MM-DD_HH-MM-SS` that came before the callback are read too: date, person and
commit, since they name no host. Tags outside `deploy/` are not.

A deploy is matched to an environment of the manifest by exact name. One that matches none is shown as such, never
hidden or guessed: it is how a wrong name is noticed.

## Consequences

- Only successful deploys are known. A failed run may have changed servers and leaves no tag.
- A host that no longer exists keeps its last deploy for ever, until its tags are deleted.
- A later partial deploy takes the place of the whole one before it: the commit of the rest of the host is not shown.
- Whoever can push to a repository can write such a tag with any content. Names and hosts are shown as text, and a tag
  that does not parse is ignored without a word.
- The addresses of the servers and the names of who deploys reach the dashboard, where every employee who signs in
  reads them.
- When the tags cannot be read, the deploys stay those of the last sync that read them; the sync says so and goes on.
- `sync` makes two more requests for all the repositories, one for each that has deploys, and one more for every
  hundred tags after the first hundred of a repository.
