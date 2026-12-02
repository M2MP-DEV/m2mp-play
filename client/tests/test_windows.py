# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Tests of the Play Together client windows with a fake host (no game client).

Python 2.7 (the client's interpreter) or 3:  python tests/test_windows.py
Checks: the windows import only m2play_host, the file interface to the
companion, invite link and QR, texts, and the default host with a fake `ui`.
"""
import os
import re
import shutil
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
PYDIR = os.path.join(os.path.dirname(HERE), "python")
FAILS = []


def check(cond, what):
	print(("ok   " if cond else "FAIL ") + what)
	if not cond:
		FAILS.append(what)


# 1. no import of a game module: only os, re and m2play_host (and uiinvite from uionline)
for name, allowed in (("uionline.py", ("os", "re", "m2play_host", "uiinvite")), ("uiinvite.py", ("m2play_host",))):
	text = open(os.path.join(PYDIR, name)).read()
	found = re.findall(r"^\s*(?:import|from)\s+([A-Za-z0-9_]+)", text, re.M)
	check(all(f in allowed for f in found), "%s imports only %s (found %s)" % (name, "/".join(allowed), found))


# 2. a fake host: widgets that remember what they were given
class Widget(object):
	def __init__(self, kind="widget"):
		self.kind = kind
		self.text = ""
		self.shown = True
		self.size = (0, 0)
		self.pos = (0, 0)
		self.label = self
		self.callback = None
		self.args = ()
		self.highlight = ""
	def SetText(self, t):
		self.text = t
	def GetText(self):
		return self.text
	def GetTextSize(self):
		return (len(self.text) * 6, 12)
	def Show(self):
		self.shown = True
	def Hide(self):
		self.shown = False
	def SetSize(self, w, h):
		self.size = (w, h)
	def SetPosition(self, x, y):
		self.pos = (x, y)
	def SetHighlight(self, state):
		self.highlight = state
	def KillFocus(self):
		pass
	def Release(self):
		self.callback = None
	def GetGlobalPosition(self):
		return (10, 20)


class Root(Widget):
	def __init__(self):
		Widget.__init__(self, "root")
		self.shown = False
		self.flags = []
	def AddFlag(self, f):
		self.flags.append(f)
	def SetTop(self):
		pass
	def SetCenterPosition(self):
		pass
	def ClearDictionary(self):
		pass
	def __del__(self):
		pass


clock = [100.0]
clip = []
made = {"edit": [], "button": [], "text": [], "bar": [], "frame": []}


def new(kind, store):
	w = Widget(kind)
	made[store].append(w)
	return w


fake = types.ModuleType("m2play_host")
fake.HOST_VERSION = 1
fake.RootWindow = Root
fake.MemFunc = lambda f: f
fake.WindowDestroy = lambda f: f
fake.NewBoard = lambda window, w, h, title, close: Widget("board")
fake.NewText = lambda parent, x, y, text, center, fit: (lambda t: (t.SetText(text), t)[1])(new("text", "text"))
fake.NewFrame = lambda parent, x, y, w, h, pick: new("frame", "frame")
fake.NewEdit = lambda parent, x, y, w, mx, ret, esc: (new("frame", "frame"), new("edit", "edit"))
def new_button(parent, x, y, w, text, cb, args):
	b = new("button", "button")
	b.text, b.callback, b.args = text, cb, args
	return b
fake.NewButton = new_button
fake.NewBar = lambda parent, x, y, w, h, color: (lambda b: (setattr(b, "size", (w, h)), b)[1])(new("bar", "bar"))
fake.Time = lambda: clock[0]
fake.CopyToClipboard = lambda t: clip.append(t) or True
fake.Connect = lambda a, p: None
fake.ChatLine = lambda t: None
fake.TravelWindow = lambda: None
sys.path.insert(0, PYDIR)
sys.modules["m2play_host"] = fake
import online_text  # noqa
fake.Text = online_text.Text
fake.Has = online_text.Has
import uionline, uiinvite  # noqa

tmp = tempfile.mkdtemp()
cwd = os.getcwd()
os.chdir(tmp)
try:
	w = uionline.OnlineWindow()
	joined = []
	w.SetJoinedEvent(lambda *a: joined.append(a))
	w.Open()
	req = uionline.ReadKeyValues("online/request.cfg")
	check(req.get("action") == "refresh" and req.get("end") == "1", "open asks the companion to refresh")
	os.remove("online/request.cfg")
	check(w.statusText is not None and w.travelButton is not None and not w.travelButton.shown, "travel button hidden")

	def state(text):
		f = open("online/state.cfg", "w")
		f.write(text)
		f.close()
		clock[0] += 1
		w.OnUpdate()

	w.OnVisibility("private")
	w.OnHost()
	req = uionline.ReadKeyValues("online/request.cfg")
	check(req.get("action") == "host" and req.get("visibility") == "private", "host request")
	clock[0] += 6
	w.OnUpdate()
	check(w.statusText.text == "The online companion is not running. Start the game from the launcher.", "missing companion reported in English")
	os.remove("online/request.cfg")

	state("seq=1\nstatus=hosting\nvisibility=invite\nhandle=Hanna\ncode=KA3PX-DEPRW\ncode_expires=1600\nupdated=1000\nguests=Gerda,Fritz\nmessage=ok_code\n")
	check(w.codeText.text == "Code: KA3PX-DEPRW (10 min left)", "code line")
	check(w.guestTexts[0].text == "Guest: Gerda" and w.guestButtons[1].shown and not w.guestButtons[2].shown, "guest rows")
	w.OnRemoveGuest(1)
	req = uionline.ReadKeyValues("online/request.cfg")
	check(req.get("action") == "remove_guest" and req.get("handle") == "Fritz", "remove a guest")
	os.remove("online/request.cfg")

	# invite window through uiinvite
	link = "https://service.example.com/join#KA3PX-DEPRW.0123456789abcdef0123456789abcdef"
	qr = "21:" + ".".join(["1fc07f", "104041"] * 10 + ["1fc07f"])
	state("seq=2\nstatus=hosting\nvisibility=invite\nhandle=Hanna\ncode=KA3PX-DEPRW\ncode_expires=1600\nupdated=1000\nguests=\n"
	      "code_link=%s\ncode_qr=%s\ncode_pin=0123 4567 89ab cdef\n" % (link, qr))
	check(w.shareButton.shown, "Link + QR offered")
	w.OnShare()
	sw = w.shareWindow
	check(sw is not None and "".join([t.text for t in sw.linkTexts]) == link, "share window shows the link")
	matrix = uiinvite.ParseMatrix(qr)
	dark = sum([sum(r) for r in matrix])
	check(len(matrix) == 21 and sum([b.size[0] // uiinvite.MODULE for b in sw.qrBars]) == dark, "QR drawn as bars (%d dark modules)" % dark)
	sw.OnCopy()
	check(clip == [link] and sw.statusText.text.startswith("Link copied"), "copy through the host: %r" % sw.statusText.text)
	check(uiinvite.ParseMatrix("21:zz") is None, "a broken matrix is refused")

	# pasted link -> code with pin
	state("seq=3\nstatus=idle\n")
	w.joinEdit.SetText("Hi " + link + " bye")
	clock[0] += 0.1
	w.OnUpdate()
	w.OnJoin()
	req = uionline.ReadKeyValues("online/request.cfg")
	check(req.get("action") == "join" and req.get("code") == "KA3PX-DEPRW.0123456789abcdef0123456789abcdef", "join sends code and pin")
	os.remove("online/request.cfg")

	# a join hands login and password to the login screen once
	state("seq=4\nstatus=joined\nmessage=ok_joined\nserver_name=Anna's world\nlogin=oguest1\npassword=secret\n")
	check(joined == [("oguest1", "secret", "Anna's world")], "join hands login over")
	req = uionline.ReadKeyValues("online/request.cfg")
	check(req.get("action") == "clear_secret", "companion told to forget the password")
	os.remove("online/request.cfg")
	state("seq=5\nstatus=idle\nmessage=err_something_new\n")
	check(w.statusText.text == "Something went wrong (something_new).", "unknown error shown with its code")
	w.OnTravel()
	check(w.travelWindow is None, "no travel window without a host window for it")
	w.Destroy()
finally:
	os.chdir(cwd)
	shutil.rmtree(tmp, ignore_errors=True)

# 3. texts: injected language, lookup, missing key, wrong argument count
online_text.SetTexts({"title": "Jouer en ligne"})
check(online_text.Text("title") == "Jouer en ligne" and online_text.Has("title"), "texts of another language injected")
online_text.SetLookup(lambda key: "X" if key == "join" else None)
check(online_text.Text("join") == "X", "lookup function asked first")
online_text.SetLookup(None)
check(online_text.Text("no_such_key") == "no_such_key" and not online_text.Has("no_such_key"), "missing key shown as the key")
check(online_text.Text("online_name") == "Online name: %s", "missing argument keeps the text")
check(online_text.Text("online_name", "Hanna") == "Online name: Hanna", "argument filled")

# 4. every text the windows ask for exists
src = open(os.path.join(PYDIR, "uionline.py")).read() + open(os.path.join(PYDIR, "uiinvite.py")).read()
keys = set(re.findall(r'Text\("([a-z0-9_]+)"', src))
keys = set([k for k in keys if not k.endswith("_")])
keys |= set(["reach_" + w for w in ("lan", "ipv6", "ipv4", "relay")]) | set(["route_" + r for r in ("lan", "ipv6", "ipv4", "relay")])
keys |= set(["desc_" + v for v in uionline.VISIBILITIES]) | set(["vis_" + v for v in uionline.VISIBILITIES]) | set(["st_friend", "st_incoming", "st_outgoing"])
missing = sorted([k for k in keys if k not in online_text._TEXTS])
check(not missing, "all text keys have an English text (missing: %s)" % missing)

# 5. the default host with a fake ui module (a client with the common layout)
for mod in ("m2play_host", "m2play_style", "uionline", "uiinvite"):
	sys.modules.pop(mod, None)


class W(Widget):
	def __init__(self, *a):
		Widget.__init__(self)
		self.flags = []
		self.parent = None
	def SetParent(self, p):
		self.parent = p
	def AddFlag(self, f):
		self.flags.append(f)
	def GetWidth(self):
		return self.size[0]
	def GetHeight(self):
		return self.size[1]
	def __getattr__(self, name):
		if not name[:1].isupper():
			raise AttributeError(name)
		return lambda *a, **k: None


fui = types.ModuleType("ui")
for n in ("Window", "Bar", "TextLine", "EditLine", "BoardWithTitleBar", "ScriptWindow"):
	setattr(fui, n, W)
fui.__mem_func__ = lambda f: f
fui.WindowDestroy = lambda f: f
fapp = types.ModuleType("app")
fapp.GetTime = lambda: 42.0
fime = types.ModuleType("ime")
sys.modules.update({"ui": fui, "app": fapp, "ime": fime})
import m2play_host  # noqa
check(m2play_host.RootWindow is fui.ScriptWindow and m2play_host.Time() == 42.0, "default host uses ui and app")
check(m2play_host.CopyToClipboard("x") is False, "no clipboard function: not copied")
fime.CopyTextToClipBoard = lambda t: 1
check(m2play_host.CopyToClipboard("x") is True, "clipboard through ime")
button = m2play_host.NewButton(W(), 5, 6, 80, "Go", lambda *a: None, ())
check(button.GetWidth() == 80 and button.pos == (5, 6) and button.label.text == "Go", "default button from m2play_style")
frame, edit = m2play_host.NewEdit(W(), 1, 2, 100, 10, None, None)
check(frame.size == (100, 20), "default edit sits in a frame")
try:
	m2play_host.Configure(Bogus=1)
	check(False, "Configure refuses unknown names")
except ValueError:
	check(True, "Configure refuses unknown names")
m2play_host.Configure(Text=lambda key, *a: "T:" + key)
check(m2play_host.Text("title") == "T:title", "Configure replaces a function")
import uionline  # noqa
w2 = uionline.OnlineWindow()
check(w2.board is not None, "the window builds on the default host")

print("\n%d failure(s)" % len(FAILS))
sys.exit(1 if FAILS else 0)
