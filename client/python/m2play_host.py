# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Host interface of the Play Together windows (version 1).

The windows in uionline.py and uiinvite.py import nothing from the game client
but this module. Everything that depends on the client lives here, as plain
module-level names that the windows look up at call time. The defaults below
fit a client with the common `ui`, `app`, `ime`, `net` and `chat` modules (the
layout of the mt2009 family); a client that differs, or wants its own look,
replaces single names before the first window is created:

	import m2play_host
	m2play_host.Configure(Frame=MyFrame, ActionButton=MyButton, Text=MyText, Has=MyHas)
	import uionline                     # only after Configure

Configure must run BEFORE the first `import uionline` / `import uiinvite`,
because the windows derive their classes from RootWindow when they are loaded.

Interface (every name can be replaced; "required" means the windows call it):

  Classes and decorators
	RootWindow            required. Base class of both windows. Needs AddFlag,
	                      SetSize, SetPosition, SetCenterPosition, GetGlobalPosition,
	                      Show, Hide, SetTop, ClearDictionary and the callbacks
	                      OnUpdate / OnPressEscapeKey. Default: ui.ScriptWindow.
	MemFunc(function)     required. Wraps a bound method for use as an event
	                      callback (no reference cycle). Default: ui.__mem_func__.
	WindowDestroy         required. Decorator for the window's Destroy().
	                      Default: ui.WindowDestroy.
	Frame                 required. Class of a bordered rectangle: no-argument
	                      constructor, SetParent, SetPosition, SetSize, Show, Hide,
	                      AddFlag, SetHighlight(name). Default: m2play_style.Frame.
	ActionButton          required. Class of a text button: ActionButton(text,
	                      callback, args), SetText, SetWidth, SetSize, SetPosition,
	                      SetParent, Show, Hide, SetHighlight(name), Release(), the
	                      attribute `label`. The callback is called as callback(*args).
	                      Default: m2play_style.ActionButton.

  Widget factories (defaults build them from the client's ui module)
	NewBoard(window, width, height, title, close_event) -> board with a title bar
	NewText(parent, x, y, text, center, fit_width)      -> text line
	NewFrame(parent, x, y, width, height, pick)         -> Frame
	NewEdit(parent, x, y, width, max_length, return_event, escape_event) -> (frame, edit)
	NewButton(parent, x, y, width, text, callback, args) -> ActionButton
	NewBar(parent, x, y, width, height, color)          -> solid bar (the QR code)
	  Text lines need SetText, GetTextSize, SetPosition, Show,
	  Hide; edits need GetText, SetText, KillFocus, Show, Hide.

  Environment
	Time()                   -> seconds as a float (default app.GetTime)
	CopyToClipboard(text)    -> True if copied (default ime.CopyTextToClipBoard)
	Connect(address, port)   open a game connection (default net.ConnectTCP);
	                         for the entry points EP1 to EP3, see README.md
	ChatLine(text)           print one line in the game chat (default
	                         chat.AppendChat(chat.CHAT_TYPE_INFO, text))
	TravelWindow()           optional second window for character travel; returns
	                         a window or None (default None: no travel button)

  Texts
	Text(key, *args)         required. Text of a key, printf-filled.
	Has(key)                 required. True if the key has a text.
	                         Default: online_text.Text / online_text.Has (English).

The file interface to the companion (online/request.cfg and online/state.cfg,
relative to the client's working folder) is not part of the host: the windows
read and write those files themselves.
"""
import online_text

HOST_VERSION = 1

# names Configure accepts
NAMES = (
	"RootWindow", "MemFunc", "WindowDestroy", "Frame", "ActionButton",
	"NewBoard", "NewText", "NewFrame", "NewEdit", "NewButton", "NewBar",
	"Time", "CopyToClipboard", "Connect", "ChatLine", "TravelWindow", "Text", "Has",
)


def _identity(function):
	return function


# ---- default implementation: a client with the common ui module -------------
try:
	import ui as _ui
except ImportError:		# the interface can still be configured completely by the host
	_ui = None

try:
	import m2play_style as _style
except ImportError:
	_style = None

if _ui is not None:
	RootWindow = _ui.ScriptWindow
	MemFunc = _ui.__mem_func__
	WindowDestroy = getattr(_ui, "WindowDestroy", _identity)
else:
	RootWindow = object
	MemFunc = _identity
	WindowDestroy = _identity

Frame = _style.Frame if _style is not None else None
ActionButton = _style.ActionButton if _style is not None else None


def NewBoard(window, width, height, title, close_event):
	board = _ui.BoardWithTitleBar()
	board.SetParent(window)
	board.SetSize(width, height)
	board.SetTitleName(title)
	board.SetCloseEvent(close_event)
	board.Show()
	return board


def NewText(parent, x, y, text, center, fit_width):
	line = _ui.TextLine()
	line.SetParent(parent)
	line.SetPosition(x, y)
	if center:
		line.SetHorizontalAlignCenter()
	if fit_width and hasattr(line, "SetFitWidth"):
		line.SetFitWidth(fit_width)	# only clients that log texts running out of the window
	line.SetText(text)
	line.Show()
	return line


def NewFrame(parent, x, y, width, height, pick):
	frame = Frame()
	frame.SetParent(parent)
	if not pick:
		frame.AddFlag("not_pick")
	frame.SetPosition(x, y)
	frame.SetSize(width, height)
	frame.Show()
	return frame


def NewEdit(parent, x, y, width, max_length, return_event, escape_event):
	frame = NewFrame(parent, x, y, width, 20, True)
	edit = _ui.EditLine()
	edit.SetParent(frame)
	edit.SetPosition(4, 3)
	edit.SetSize(width - 8, 16)
	edit.SetMax(max_length)
	edit.SetReturnEvent(return_event)
	edit.SetEscapeEvent(escape_event)
	edit.Show()
	return frame, edit


def NewButton(parent, x, y, width, text, callback, args):
	button = ActionButton(text, callback, args)
	button.SetParent(parent)
	button.SetWidth(width)
	button.SetPosition(x, y)
	button.Show()
	return button


def NewBar(parent, x, y, width, height, color):
	bar = _ui.Bar()
	bar.SetParent(parent)
	bar.AddFlag("not_pick")
	bar.SetColor(color)
	bar.SetPosition(x, y)
	bar.SetSize(width, height)
	bar.Show()
	return bar


def Time():
	import app
	return app.GetTime()


def CopyToClipboard(text):
	import ime
	return bool(hasattr(ime, "CopyTextToClipBoard") and ime.CopyTextToClipBoard(text))


def Connect(address, port):
	import net
	net.ConnectTCP(address, int(port))


def ChatLine(text):
	import chat
	chat.AppendChat(chat.CHAT_TYPE_INFO, text)


def TravelWindow():
	return None


Text = online_text.Text
Has = online_text.Has


def Configure(**names):
	"""Replace host functions. Unknown names raise ValueError, so a typo does
	not pass silently. Call before importing uionline / uiinvite."""
	for name in names:
		if name not in NAMES:
			raise ValueError("m2play_host: unknown name %r (known: %s)" % (name, ", ".join(NAMES)))
	globals().update(names)
