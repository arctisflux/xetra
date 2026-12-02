# Operator-supplied ARTEX goes here

This directory is mounted **read-only** into the sandbox runner at `/opt/artex`.

Xetra does **not** ship ARTEX. If you are using the sandbox to run ARTEX against
the Phase 3 deliberately-vulnerable target, place your own, separately obtained
copy of ARTEX in this directory. It will only ever run inside the no-egress
`labnet` network, against targets inside this compose project — never anything
you do not own.

This directory is otherwise empty and git-ignored.
