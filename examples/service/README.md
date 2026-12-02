# Running the host companion as a service

The companion runs in the foreground (`m2play_companion.py run`) and stops cleanly on SIGTERM or Ctrl+C. Run it as a
service on a machine that hosts a world for friends. Paths, the user and the `--admit` command are examples; see
`../../companion/README.md` for the options and `../../docs/admit-contract.md` for the admit command.

| System | File | Install |
|---|---|---|
| Linux (systemd) | `m2play-companion.service` | copy to `/etc/systemd/system/`, `systemctl daemon-reload`, `systemctl enable --now m2play-companion` |
| macOS (launchd) | `org.m2play.companion.plist` | copy to `~/Library/LaunchAgents/`, `launchctl bootstrap gui/$(id -u) <file>` |
| Windows | Task Scheduler | see below |

The data folder holds the account key and the tunnel key; it must be readable only by the service user.

## Windows

`m2play_companion.py` is not a Windows service program, so `sc.exe create` cannot start it directly. Use the Task
Scheduler, which restarts it after a failure and runs it without a logged-in user:

    schtasks /Create /TN "m2play companion" /SC ONSTART /RU "NT AUTHORITY\LOCALSERVICE" /RL LIMITED ^
      /TR "\"<python.exe>\" <m2play>\companion\m2play_companion.py run --data-dir %ProgramData%\m2play --admit cmd:<m2play>\admit.cmd"

Then, in the Task Scheduler window, open the task and under Settings tick "If the task fails, restart every 1 minute".
Start it at once with `schtasks /Run /TN "m2play companion"`, stop it with `schtasks /End /TN "m2play companion"`.
`<python.exe>` is the full path of Python 3, `<m2play>` the folder of this project. Give the service account write access
to `%ProgramData%\m2play` and no other user read access.

Running it with `sc.exe` needs a service wrapper program that starts `python.exe` with the same arguments; such
wrappers are separate projects with their own licences and are not part of m2play.
