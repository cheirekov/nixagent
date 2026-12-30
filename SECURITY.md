# Security

Please report vulnerabilities privately through **Security → Report a vulnerability** in
the GitHub repository. Do not open a public issue.

Include the version, the mode of the machine (`report`, `stage` or `apply`) and the steps
to reproduce. Remove keys, invitations and join codes from logs.

Only the latest release receives fixes during the beta.

## What the keys can do

| Key | If it is stolen |
| --- | --- |
| hub | the attacker sees the reports and can stop deliveries |
| operator | the attacker can apply a system that was already approved |
| release, recovery | the attacker controls the machines |

The hub process does not read the operator, release and recovery keys.
