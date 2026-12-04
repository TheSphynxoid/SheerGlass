# Contributing to SheerGlass

Thanks for your interest. SheerGlass is a one-person project, so contributions
are welcome but reviewed when time allows. For anything larger than a small
fix, open an issue first so we can agree on the approach before you write it.

## Licence of contributions

SheerGlass is licensed under the [Apache License, Version 2.0](LICENSE).
Unless you say otherwise, anything you submit is licensed under the same terms,
as section 5 of the licence states. You keep the copyright to your work.

## Sign your commits (DCO)

Every commit must carry a `Signed-off-by` line. By adding it, you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/), which
in short means:

1. you wrote the change, or otherwise have the right to submit it under the
   project's open-source licence;
2. if it is based on earlier work, that work is under a licence that allows
   you to submit it here;
3. you understand that the contribution and your sign-off, including your
   name and email, are public and kept in the project's history.

The full text at the link above is what you are agreeing to.

Add the line with `-s`:

```sh
git commit -s -m "fix: describe the change"
```

That appends:

```
Signed-off-by: Your Name <you@example.com>
```

The name and email must match the commit's author. To sign off commits you
already made, run `git commit --amend -s` for the last one, or
`git rebase --signoff main` for every commit on your branch, then force-push
the branch.

## AI-assisted contributions

Code written with AI tools is fine. You are responsible for it in the same way
as code you typed: you have read it, you understand it, and your sign-off
covers it. Don't add AI attribution trailers to commits.

## Before you open a pull request

Read [AGENTS.md](AGENTS.md). It has the build and test commands and the
project's rules, and it applies to people as much as to coding agents. In
particular:

- run `sh build.sh`, `go vet ./...` (and the `GOOS=linux` vet it lists) and
  `go test ./...`, and make sure all three pass;
- keep secrets out of errors, logs, audit entries and output;
- SheerGlass touches only its own Docker objects;
- document user-facing changes in `docs/install.md` or `docs/agents.md`, and
  name any new command in `docs/agents.md`;
- code that runs as root on a box gets a careful review before it merges.
