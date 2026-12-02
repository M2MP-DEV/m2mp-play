# Admit contract

The companion never touches the game's database. A guest needs a game account on the host's server; an external program creates and locks it.

```
python3 companion/m2play_companion.py run ... --admit cmd:/path/to/program
```

The program is called as:

| Call | Meaning |
|---|---|
| `program admit <login>` | Create the account `<login>` or renew it; the password is one line on stdin. Exit code 0 on success, anything else makes the join fail. |
| `program revoke <login>` | Lock the account again. The exit code is ignored. |

Rules for the program:

- `<login>` matches `o[a-z0-9]{1,14}`. Only logins the program itself created may be changed.
- `admit` is idempotent: when the login exists, it renews the password and unlocks the account.
- The password has 14 characters. The companion generates it and keeps it only in memory and in the sealed answer to the guest. Store it hashed in the way the game server expects.
- The program is called once per guest at join time and once per guest when the guest is removed or the host stops hosting. It must finish within 30 seconds.
- No output is read. The companion passes no credentials on the command line.

`--admit test` makes the companion hand out logins without calling anything (demos and tests).

`--admit stackctl` and `--admit docker:<container>` are reserved names; the companion stops with an error that points here until they are implemented. The same result is available now with the ready-made program [`server/m2play-admit`](../server/README.md), which implements this contract on top of a SQL account store:

```sh
M2PLAY_ADMIT_VIA=stackctl:/srv/game/stack.toml \
M2PLAY_ADMIT_SCHEMA=/opt/m2play/server/schemas/tieru-2.2.16.sql.txt \
M2PLAY_ADMIT_GUESTS=/srv/game/m2play-guests.txt \
python3 companion/m2play_companion.py run ... --admit cmd:/opt/m2play/server/m2play-admit
```

(`cmd:` takes one program without arguments, so the settings travel as environment variables.)

## Example

```sh
#!/bin/sh
case "$1" in
  admit)  read -r password; mysql_create_or_renew "$2" "$password" ;;
  revoke) mysql_lock "$2" ;;
esac
```

`mysql_create_or_renew` and `mysql_lock` stand for whatever writes to the game's account table. A runnable stub that only keeps a list of logins is in [`examples/admit-example.sh`](../examples/admit-example.sh).

## Embedding

A program that embeds the companion can offer more kinds: subclass `Admitter`, override `create()` and `lock()`, and return it from `Hooks.make_admitter()`. See the README of the companion.
