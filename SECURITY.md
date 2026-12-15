# Security policy

## Reporting a problem

Please don't open a public issue, pull request or discussion for a security
problem. Report it privately on GitHub instead: the **Security** tab of this
repository, then **Report a vulnerability**. Only the maintainers see it.

Say what an attacker can do, what they need first (an account, a role, an
agent's access, a place on the network), the version, and how to reproduce
it. Please leave out real secrets and other people's data, and test only on
a server of your own.

SheerGlass is a small project. We aim to answer within 3 days, and to tell
you within 7 days whether we could reproduce it and what happens next.

## Which versions get fixes

The latest release. SheerGlass is pre-1.0, so a fix comes as a new patch
release rather than for older versions. Upgrade with `sheerglass upgrade`.

## What happens with a report

1. We confirm it privately and look for the same mistake elsewhere.
2. We prepare the fix and have it reviewed without publishing the details.
3. We release the fix, signed like every release.
4. We publish a security advisory on GitHub with the affected versions, what
   an attacker could do, and what to do about it. We credit you, if you like.

If others are already using the problem to attack people, we say so early,
with whatever protects them until the fix is out. We ask you to keep the
details private until the fix is released, and at most 90 days.

## What counts

Anything that lets someone do or see more than SheerGlass allows them. For
example: reading a secret, reaching another organisation's or app's data, an
agent acting without the approval it needs, running code on a server, or
installing an unsigned release.

Some things are by design: an operator of a server, or anyone with root on
it, can read what runs there, and an app can read its own secrets. The known
gaps are in [docs/follow-ups.md](docs/follow-ups.md).
