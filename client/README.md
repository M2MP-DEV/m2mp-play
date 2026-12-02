# client

The windows of Play Together inside the game client: "Play online" (host a game, join with a code, friends, public games) and "Share the invite" (link and QR code). Python 2.7 (the client's own interpreter; the files also run on Python 3). They need no engine change beyond the three optional entry points below.

| File | Purpose |
|---|---|
| `python/m2play_host.py` | The host interface: everything the windows need from the game client, with a default implementation for a client with the common `ui`, `app`, `ime`, `net` and `chat` modules. |
| `python/uionline.py` | The "Play online" window. Imports only `m2play_host`. |
| `python/uiinvite.py` | The "Share the invite" window. Imports only `m2play_host`. |
| `python/m2play_style.py` | Default frame and button, drawn with plain bars (no picture files). |
| `python/online_text.py` | English texts. `SetTexts()` and `SetLookup()` add other languages. |
| `tests/test_windows.py` | Test with a fake host, no game client: `python2.7 tests/test_windows.py`. |

Copy the five files in `python/` into the client's script folder (the one that holds `ui.py`; with packed scripts, into the pack that holds it). They are a flat set of modules, no folders.

## How the window talks to the companion

The client has no HTTP and no tunnel. The windows write `online/request.cfg` and read `online/state.cfg` in the client's working folder; the companion (`../companion`, or your launcher, see the companion README) does the networking. After a successful join the companion puts login and password into `state.cfg`; the window hands them to your login screen once and the companion forgets the password. The window offers itself only while `online/state.cfg` exists (`uionline.CompanionRuns()`).

## Host interface (`m2play_host.py`, version 1)

A client that differs from the common layout, or wants its own look, replaces single names before the first window is loaded:

```python
import m2play_host
m2play_host.Configure(Frame=MyFrame, ActionButton=MyButton, Text=MyText, Has=MyHas)
import uionline        # only after Configure: the windows derive their classes from RootWindow
```

`Configure` rejects names it does not know. The full list, with the calls each name must support, is in the module's docstring. In short:

| Group | Names |
|---|---|
| Classes | `RootWindow` (default `ui.ScriptWindow`), `Frame`, `ActionButton` (default `m2play_style`), `MemFunc` (`ui.__mem_func__`), `WindowDestroy` (`ui.WindowDestroy`) |
| Widgets | `NewBoard`, `NewText`, `NewFrame`, `NewEdit`, `NewButton`, `NewBar`. The defaults build them from `Frame`, `ActionButton` and `ui`, so replacing the two classes is usually enough for the look. |
| Environment | `Time()`, `CopyToClipboard(text)`, `Connect(address, port)`, `ChatLine(text)`, `TravelWindow()` |
| Texts | `Text(key, *args)`, `Has(key)`. Default: `online_text` (English). |

`Connect` and `ChatLine` are for the entry points below; the two windows themselves do not call them. `TravelWindow()` may return a window of your own for moving characters between servers; the default returns `None` and the window then never shows that button.

Other languages: `online_text.SetTexts({"title": "...", ...})` replaces single texts, `online_text.SetLookup(function)` asks your own text system first (`function(key)` returns a text or `None`). Or replace `Text` and `Has` in the host as above.

Reference host files: M2MP's own is `client/packs/root/m2mp_playhost.py` in the M2MP repository (its look and 17 languages).

## Entry points (all optional)

Without them the companion still works: the game client connects to `127.0.0.1` and the guest uses the companion's own interface. Each point is a few lines at the named function; find it by name in your source.

| Point | Where | How |
|---|---|---|
| EP1: server entry `127.0.0.1` | `serverinfo.py`: the server list `SERVER_LIST` is filled by `__AddServerToServerList(server_data)`, called once with a dictionary such as `SERVER_PRODUCTION` (search for `auth_base_port`). | Add a second dictionary with `host` `127.0.0.1`, the auth and channel ports of the host's game (the companion forwards exactly these through its tunnel) and a name such as `Play together`. The guest picks it like any server; the companion carries the connection to the host. M2MP fills its entry from `coop.cfg` instead (`ReloadCoopServer`), because the ports follow the joined game. |
| EP2: login button | `intrologin.py`, class `LoginWindow`: `__LoadScript` (search for `online/state.cfg`) shows the button, `__OnClickOnlineButton` opens the window, `OnOnlineJoined(login, password, serverName)` takes the join. | Add a button next to the others, shown only if `uionline.CompanionRuns()`. Its click handler creates `uionline.OnlineWindow()` once, calls `SetJoinedEvent(host.MemFunc(self.OnOnlineJoined))` and `Open()`. `OnOnlineJoined` selects the `127.0.0.1` entry from EP1 and fills the login and password fields. A join made in the game waits in `state.cfg`: in `__LoadScript` call `uionline.Destroy()` (drops the game-phase window) and `uionline.ConsumePendingJoin(host.MemFunc(self.OnOnlineJoined))`. |
| EP3: button in the game | `uisystem.py`, class `SystemDialog`: `LoadDialog` binds the buttons, `__ClickOnlineButton` is the handler (search for `online_button`). | A button whose handler closes the menu and calls `uionline.Open()` (one window, kept until `uionline.Destroy()`). To start a connection from your own code use `m2play_host.Connect(address, port)`; to print a line in the chat use `m2play_host.ChatLine(text)`. |

Check: start the companion, open the window (it must show "Online name" or the sign-up field instead of "The online companion is not running"), host a game, and join from a second client.

The step-by-step guide for a foreign source (`docs/integrate-play-together.md`) builds on this page.

## Pack build

M2MP lays the five files into its `root` pack through `m2pack build ... --add extern/m2play/client/python` (see `tools/mac/build-packs.sh` and `tools/build-all.ps1`).
