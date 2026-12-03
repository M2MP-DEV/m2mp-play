<!-- SPDX-License-Identifier: MIT -->
# m2play-admit

The admit program of the host companion for servers that keep accounts in an SQL database. It implements
[`docs/admit-contract.md`](../docs/admit-contract.md): the companion calls it once per guest to create the guest's game
account and once to lock it again. Python 3, standard library only, one file: [`m2play-admit`](m2play-admit).

    m2play-admit [--via ...] [--schema FILE] [--guests FILE] admit  <login>     # password: one line on stdin
    m2play-admit [--via ...] [--schema FILE] [--guests FILE] revoke <login>

Exit code 0 on success; 1 when the database refuses, the login is taken or the schema is wrong; 2 on a usage error.

## Where the SQL goes (`--via`)

| Value | Meaning |
|---|---|
| `stackctl[:<stack.toml>]` | `stackctl [-c stack.toml] db sql` of m2native (the private MariaDB of the stack). `stackctl` is taken from `M2PLAY_STACKCTL` or `PATH`. |
| `cmd:<program and arguments>` | The SQL is written to the program's stdin; it prints the result rows. Use it with a database client that finds its login in an option file, for example `cmd:mariadb --defaults-extra-file=/etc/game/admit.cnf -N -B`. |
| `docker:<container>` | `docker exec -i <container> mariadb -uroot -N -B`, the root password read inside the container. |

## The schema file (`--schema`)

A plain SQL text with three sections, each started by a `-- @name` line (other `--` lines are comments):

* `@hash mysql41|sha1|sha256|md5` - how `{{password_hash}}` is made (default `mysql41`, MariaDB's `PASSWORD()` form).
* `@create` - makes the guest unless the login exists and ends with `SELECT ROW_COUNT();`. Anything but `1` as the
  last value means "login taken" and the join fails.
* `@renew` - the guest joins again: new password, unlocked.
* `@revoke` - locks the account.

Placeholders: `{{login}}`, `{{password_hash}}`, `{{social_id}}` (7 random digits). An unknown placeholder is an error.
Ready-made files in [`schemas/`](schemas):

* `tieru-2.2.16.sql.txt`: the 2.2.16 table `account.account` (login, password, social_id, status; locked = `BLOCK`).
* `generic-example.sql.txt`: a commented example for your own table; copy and rename the columns.

## Use with the companion

`--admit cmd:<program>` takes one program without arguments, so the settings go in the environment:

```sh
M2PLAY_ADMIT_VIA=stackctl:/srv/game/stack.toml \
M2PLAY_ADMIT_SCHEMA=/opt/m2play/server/schemas/tieru-2.2.16.sql.txt \
M2PLAY_ADMIT_GUESTS=/srv/game/m2play-guests.txt \
python3 companion/m2play_companion.py run ... --admit cmd:/opt/m2play/server/m2play-admit
```

On Windows start the companion with `--admit cmd:<folder>\server\m2play-admit.cmd` (a program without an extension cannot be
started there) and set the three variables with `set` or `$env:`. `--via cmd:` keeps backslashes in paths there.

(`M2PLAY_ADMIT_DEBUG=1` shows the error text of the database client.)

## Safety

* The login must match `o[a-z0-9]{1,14}` and the password `[A-Za-z0-9]{6,64}` before any SQL is built.
* Only logins listed in the guests file (default `./m2play-guests.txt`, mode 600) are renewed or locked, so a guest can
  never take over a player's account; a login that already exists in the table and is not on the list is refused.
* The password is hashed in the program. The SQL holds the hash only, travels on the runner's stdin, and no password or
  hash appears on a command line or in a message.

## Tests

`tests/run_all.sh` at the top of the repository folder runs `server/tests`. A real run against MariaDB (a throwaway
private instance made by stackctl in a temporary folder) happens when `M2NATIVE_MARIADB_BASEDIR` points to a MariaDB
installation and the m2native `stackctl` is next to this folder; otherwise that test is skipped.
