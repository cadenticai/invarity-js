# Security

## Reporting a problem

Please don't open a public issue for a security problem. Report it privately, either:

- through GitHub's **Report a vulnerability** button on this repository's Security tab (private
  vulnerability reporting), or
- through the form at https://reguard.site/contact/.

Include what you found, how to reproduce it, and what an attacker could do with it. We'll confirm
we received it, keep you updated while we fix it, and credit you in the release notes if you'd
like.

## What to report

- Anything in the browser script or the server package that could leak a visitor's data, a site's
  key or a request value, or let someone forge or replay a verdict.
- Anything that could break or slow a host page or server.
- Ways to slip past Reguard's detection. These help attackers most when published, so please send
  them privately too.

Problems with the hosted service at reguard.site can be reported the same way.

## Supported versions

Fixes go into the latest release. Pinned script versions (`/_s/sdk/<version>.js`) never change once
published; a fix ships as a new version.
