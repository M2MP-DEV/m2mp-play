<!-- SPDX-License-Identifier: MIT -->
# Integrate Play Together into your server and client

Two paths. The first needs no change in the engine of the server or the client: a companion next to the server (host),
a companion next to the client (guest), a tunnel between them, and a small program that creates guest accounts. The
second adds three optional entry points in the client's Python scripts so the windows of Play Together appear inside
the game. Every step has four parts: what, where, how and check.

The first path was written against the documented interfaces of the companion, `m2play-admit` and `stackctl`. It has not
been run end to end against a foreign server source; every "Check" below is what you should see, and the ones that need a
live game server are marked as such. Nothing here depends on the engine family.

## Prerequisites

| Need | Detail |
|---|---|
| Both machines | Python 3.11 or later, the folder `companion/` of this repository, the secure channel library (`../secure`, built with CMake, found through `M2PLAY_SECURE_LIB` or next to the companion). libsodium is loaded through ctypes (`M2PLAY_LIBSODIUM`). |
| Matchmaking service | You or someone else operates one; there is no default. Its URL and its 64-hex public key go into `setup`. |
| Host | A running game server whose auth and channel ports answer on the host machine (for example under `stackctl`, see `docs/integrate-server.md` of m2native). |
| Guest | A game client that can connect to `127.0.0.1` with a port you choose. |
| Scripts (second path) | The client's Python is 2.7; the files in `client/python` also run on Python 3. |

## Windows notes (path A)

Tried on Windows 11 with Python 3.13 (not against a live game server):

* Use `python` or `py -3` where this page says `python3` (`python3` on Windows is often only a Store stub). Environment
  variables are set with `set NAME=value` (cmd) or `$env:NAME = "value"` (PowerShell) before the command, one per line;
  the `\` line continuation of the examples does not exist there.
* The companion starts the `--admit` program itself, without a shell, so a file without an extension cannot be started.
  Use `--admit cmd:<folder>\server\m2play-admit.cmd` (a small starter that runs `m2play-admit` with `py -3` or `python`).
  Inside `m2play-admit --via cmd:<program>` backslashes in paths are kept, and double quotes group a path with spaces:
  `--via cmd:"<MariaDB folder>\bin\mariadb.exe" -uroot -N -B`.
* The secure channel library is built with CMake and MSVC (`cmake -S secure -B <build>`, then `cmake --build <build>
  --config Release`); point `M2PLAY_SECURE_LIB` to `<build>\Release\m2play_secure_c.dll`. Without it the secure tunnel
  tests are skipped, and `setup` and `register` still need libsodium (`M2PLAY_LIBSODIUM`, or `libsodium.dll` beside the companion).
* `tests/run_all.sh` needs a POSIX shell (Git Bash) and does not find a DLL in the `Release` folder of an MSVC build; run
  the three test commands of its last lines by hand instead. The tests that start the matchmaking service (a shell script
  with `php` or Docker) are skipped on Windows.

## Path A: no engine change

### Step A1: set up and register (host and guest)

**What.** Point the companion at the service and create the local identity.

**Where.** Any folder you choose as `--data-dir` (it holds keys and state; keep it private).

**How.**

    python3 companion/m2play_companion.py setup --data-dir <dir> --service-url <service URL> --service-key <64 hex>
    python3 companion/m2play_companion.py register --data-dir <dir> <handle>

**Check.** Both commands end without error, and `<dir>` now holds the files the companion created. On the host,
`<dir>/tunnel.key` appears at the first hosting.

### Step A2: the admit program (host)

**What.** The companion never writes to the game's database. The host gives it a program that creates a guest account at
join time and locks it afterwards (`docs/admit-contract.md`): `<program> admit <login>` with the password on stdin, and
`<program> revoke <login>`. Logins match `o[a-z0-9]{1,14}`.

**Where.** Your account table. You need its database, table and the columns for login, password hash and a lock flag.
A server that uses a different hash than the common one is the most frequent reason to adapt the schema file.

**How.** Use the ready-made `server/m2play-admit` with an SQL file of your own:

1. Copy `server/schemas/generic-example.sql.txt`, rename the table and columns, and set `-- @hash` to the form your
   login code compares (`mysql41`, `sha1`, `sha256` or `md5`). Keep the three sections `@create`, `@renew`, `@revoke`.
   `@create` must end with `SELECT ROW_COUNT();`.
2. Tell it where the SQL goes: with `stackctl` (`stackctl:<stack.toml>`), any database client (`cmd:<program>`), or a
   container (`docker:<container>`).
3. Start the host companion with the program in the environment (the `cmd:` kind takes no arguments):

       M2PLAY_ADMIT_VIA=stackctl:/srv/game/stack.toml \
       M2PLAY_ADMIT_SCHEMA=/srv/game/admit.sql.txt \
       M2PLAY_ADMIT_GUESTS=/srv/game/m2play-guests.txt \
       python3 companion/m2play_companion.py run --data-dir <dir> --client-dir <client folder> \
           --admit cmd:/opt/m2play/server/m2play-admit \
           --address <host address> --auth-port <auth port> --channel-port <channel port>

   Your own program instead of `m2play-admit` works the same way; `examples/admit-example.sh` is a stub that only keeps a
   list. `--admit test` hands out logins without creating accounts (demos).

**Check.** Without a game server: `echo abcdef123456 | M2PLAY_ADMIT_VIA=... M2PLAY_ADMIT_SCHEMA=... M2PLAY_ADMIT_GUESTS=...
server/m2play-admit admit oguest1` exits 0, and one row for `oguest1` exists in your account table; `... revoke oguest1`
locks it. `tests/run_all.sh` runs the tests of the program; the run against a real database needs
`M2NATIVE_MARIADB_BASEDIR`.

### Step A3: guest companion

**What.** Run the companion next to the guest's client. It listens on `127.0.0.1` and carries the connection through the
tunnel to the host.

**How.**

    python3 companion/m2play_companion.py run --data-dir <dir> --client-dir <client folder>

The guest then joins with `join --code <code or link>` from a shell, or through the file interface (`online/request.cfg`
and `online/state.cfg` in the client folder) if your launcher writes it. Connection paths, tried in order: home network,
IPv6, IPv4 with automatic port mapping, relay over HTTPS. All four carry Noise NX encryption inside the tunnel, whatever
protocol the game speaks, so a game that sends plaintext needs no change.

**Check.** The state file shows a joined host and the local ports. Start the client by hand, enter `127.0.0.1` and the
login and the password the companion printed, and the character selection of the host's server appears. (Needs the
live server.)

### Step A4: host a game

**What.** The host opens one tunnel port (11900/TCP) in front of the auth and channel ports; only those pass, and only
after the per-guest check.

**How.** The host companion from step A2 is already running; `friend` and `lobbies` work from a shell; the invite code or link for the guest comes from the companion's state. Limits come from `--invite-minutes`, `--invite-uses` and `--max-guests`.

**Check.** A second machine joins with the link; after the guest leaves, the guest's account is locked (the SQL row of
`revoke`).

## Path B: windows inside the game (optional)

Use it when you want the game's own login screen and menu to open the Play Together windows. The windows talk to the
companion through the two files above; the game needs no network code for them.

### Step B0: install the modules

**What.** Put the five files of `client/python` (`m2play_host.py`, `uionline.py`, `uiinvite.py`, `m2play_style.py`,
`online_text.py`) into the client's script folder, the one that holds `ui.py`; with packed scripts, into the pack that
holds it. They are a flat set of modules.

**Where.** Your client's script pack.

**How.** Copy the files. If your client's `ui`, `app`, `ime`, `net` and `chat` modules have the common layout, nothing
else is needed. Otherwise replace single names before the first window is loaded:

    import m2play_host
    m2play_host.Configure(Frame=MyFrame, ActionButton=MyButton, Text=MyText, Has=MyHas)
    import uionline        # only after Configure

`Configure` rejects unknown names; the module's docstring lists every name and the calls it must support.

**Check.** `python2.7 client/tests/test_windows.py` runs the windows against a fake host without a game client.

### Step EP1: server entry 127.0.0.1

**What.** The guest's client gets a server list entry that points at the companion.

**Where.** `serverinfo.py`: the list is built by `__AddServerToServerList(server_data)`; search for `auth_base_port`.

**How.** Add a second dictionary with `host` `127.0.0.1`, the host game's auth and channel ports (the companion forwards
exactly these) and a name such as `Play together`. Example (place it after your existing entry):

    SERVER_COOP = dict(EXISTING_ENTRY)          # copy the dictionary your list already uses
    SERVER_COOP.update(name="Play together", host="127.0.0.1")   # then set the two ports to the host game's
    __AddServerToServerList(SERVER_COOP)

Use the key names of your own dictionary for name, host and ports.

**Check.** The entry shows in the server list and a connection attempt reaches the companion's local port.

### Step EP2: login button

**What.** A button on the login screen opens "Play online".

**Where.** `intrologin.py`, class `LoginWindow`: `__LoadScript` (search for `online/state.cfg` or a button of your own list),
a click handler, and `OnOnlineJoined(login, password, serverName)`.

**How.** Show the button only if `uionline.CompanionRuns()`. The handler creates `uionline.OnlineWindow()` once, calls
`SetJoinedEvent(host.MemFunc(self.OnOnlineJoined))` and `Open()`. `OnOnlineJoined` selects the `127.0.0.1` entry from EP1
and fills the login and password fields. A join made in the game waits in `state.cfg`: in `__LoadScript` call
`uionline.Destroy()` and `uionline.ConsumePendingJoin(host.MemFunc(self.OnOnlineJoined))`.

**Check.** With the companion running the button shows; without it it does not. A join fills the two fields.

### Step EP3: button in the game

**What.** A menu button opens the window while playing.

**Where.** `uisystem.py`, class `SystemDialog`: `LoadDialog` binds the buttons; search for a button handler of your own
list.

**How.** A button whose handler closes the menu and calls `uionline.Open()`. To start a connection from your own code use
`m2play_host.Connect(address, port)`; to print a line in the chat use `m2play_host.ChatLine(text)`.

**Check.** Open the window from the menu in the game, host a game and join from a second client.

## Problems and what to do

| Message | Cause | Remedy |
|---|---|---|
| "The online companion is not running" in the window | `online/state.cfg` missing | Start the companion with `--client-dir` set to the client folder. |
| Join fails at once | The admit program exited non-zero | Set `M2PLAY_ADMIT_DEBUG=1`; check the table, the hash form and that `@create` ends with `SELECT ROW_COUNT();`. |
| "login taken" | The login exists and is not in the guests file | Only logins the program made are changed; pick another login or delete the stale row. |
| Secure channel library not found | `M2PLAY_SECURE_LIB` not set | Build `../secure` with CMake and set the variable. |
| Guest connects but the character list is empty | Ports in EP1 differ from the host's game | Use the ports the host companion was given. |
| Both ends refuse to talk | One side runs `--insecure-lan` | Never mix; use it for local tests on both sides only. |
