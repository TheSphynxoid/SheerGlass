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

Before v1.0, one: the newest minor version (the `20` in `v0.20.1`). A security
fix, however serious, comes only in it; an older minor gets none, so upgrade
with `sheerglass upgrade`.

From v1.0 on, two: the newest minor, and for serious problems the one before
it, for 30 days after it was replaced. Anything older gets no fixes.

A fix is a patch release that contains only fixes. If one needs a change a
patch may not carry, such as a change to the database, it comes as a new minor
version. Where we can, a patch that limits the problem comes first.

## How a server learns of a problem

Every release from v0.19.0 on carries a signed list of all security fixes so
far, and the versions each problem is in. A server reads the newest list every
6 hours. It compares its own version with it, and that of the agent on every
node. If one of them has a known problem, it alerts its operators and says so,
with the version that fixes it, until the server and the agents are updated. Servers set up
with v0.19.0 or later install patch releases by themselves, unless an operator
turned that off. See "Security updates" in [docs/install.md](docs/install.md).

## What happens with a report

1. We confirm it privately and look for the same mistake elsewhere.
2. We prepare the fix and have it reviewed without publishing the details.
3. We release the fix, signed like every release.
   Its signed list names the problem, so servers that have it start to alert.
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
it, can read what runs there, and an app can read its own secrets. A sign-in
token reaches every organisation of its account through `sheerglass org use`,
as the web UI's switcher does, so treat it like a password. The known
gaps are in [docs/follow-ups.md](docs/follow-ups.md).
