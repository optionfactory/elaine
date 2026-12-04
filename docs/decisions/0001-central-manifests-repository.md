# 1. Central manifests repository

## Context

A repository classifies itself with an `elaine.yaml` at its root. Some repositories cannot or should not carry one: a
fork of an upstream project, where the file diverges from upstream and ends up in the pull requests sent there; a
repository of a customer, where a file of ours is unwanted. Without a manifest they show as without manifest, and
nothing can say who owns them, how critical they are or which compliance frameworks apply.

## Decision

A repository of the organization, `elaine-<organization>-manifests` or the one `manifests_repository` names in
`elaine.conf.json`, holds at its root `elaine-<name>.yaml`: the manifest of the repository `<name>`, in the same schema
as `elaine.yaml`. The prefix keeps the central files apart from the repository's own `elaine.yaml` and from any other
YAML file at the root, with no directory to remember. Only that repository is read for these files. `scan` reads them
from the archive of that repository that `sync` already downloads, once per scan, so no other access to GitHub is
needed. The default name needs no configuration; there is no setting that turns the central manifests off, so creating
a repository of the default name is enough to start them.

An `elaine.yaml` in the repository wins whole over the central file: no field is merged, so what a repository declares
is always read from one file.

## Alternatives rejected

- **GitHub custom properties.** They hold flat values only, so no stewards, environments or compliance block; reading
  them needs one more permission of the GitHub App.
- **Overrides in `elaine.conf.json`.** The file lives on the scanning machine, next to the token: it is neither
  versioned nor reviewed.
- **Editing from the dashboard, stored by the server.** A second source of truth, which a restore of the server loses;
  it needs write permissions on the dashboard and a history of its own.
- **GitHub topics.** No structure and no access control: anyone who can edit the repository can change them.

## Consequences

- A repository with both its own `elaine.yaml` and a central file shows a failed `elaine`/`central-manifest` check; a
  central file naming no repository of the organization shows as a failed `elaine`/`orphan-manifests` check of the
  manifests repository.
- Whoever can create a repository named `elaine-<organization>-manifests`, when none exists yet, declares the
  manifests of the repositories without their own, like whoever can write to the manifests repository.
- A change of a central file makes its repository be scanned again in full, even when the repository did not change:
  the unchanged repositories are skipped by comparing their stored scan with what the central files declare now.
