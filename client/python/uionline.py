# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""The "Play online" window of Play Together.

Host a game (lobby kind: private, friends, invite only, public), show the
invite code (withdraw it at once), list and remove guests, join with a code,
friends and public games, delete the online account. The client has no HTTP:
it talks to the companion (companion/m2play_companion.py, or a launcher) through
two small files in the client's working folder:

  online/request.cfg  written here: key=value lines, the last one "end=1"
  online/state.cfg    written by the companion, read here twice a second

"Link + QR" opens uiinvite.py: the invite link and its QR code carry the code
and the pin of the host's key; a pasted link is turned into the code here and
the companion checks the host key when joining.

The window imports nothing from the game client except m2play_host (see its
description for the host interface and how to configure it). Python 2.7 and 3.
"""
import os
import re
import m2play_host as host

REQUEST_PATH = "online/request.cfg"
STATE_PATH = "online/state.cfg"
COMPANION_TIMEOUT = 5.0
VISIBILITIES = ("private", "friends", "invite", "public")
WIDTH = 372
HEIGHT = 626
FRIEND_ROWS = 5
LOBBY_ROWS = 3
GUEST_ROWS = 3
SHIFT = 38			# everything below the host frame moved down for the guest rows
DELETE_CONFIRM_SECONDS = 5.0
CODE_TEXT_WIDTH = 164	# the code line keeps clear of "Link + QR" and "Withdraw"
JOIN_MAX = 120		# room to paste a whole invite link
# an invite link (or its end): code and the 32 hex pin of the host's key
LINK_RE = re.compile(r"([A-Za-z0-9]{5})-?([A-Za-z0-9]{5})\.([0-9A-Fa-f]{32})(?![0-9A-Fa-f])")


def ReadKeyValues(path):
	values = {}
	try:
		f = open(path, "r")
	except IOError:
		return None
	try:
		for line in f.readlines():
			line = line.rstrip("\r\n")
			if "=" in line:
				key, value = line.split("=", 1)
				values[key.strip()] = value.strip()
	finally:
		f.close()
	return values


def CleanValue(text):
	return "".join([c for c in str(text) if 32 <= ord(c) < 127 and c != "="])[:64]


class OnlineWindow(host.RootWindow):
	def __init__(self):
		host.RootWindow.__init__(self)
		self.Initialize()
		self.__Build()

	def __del__(self):
		base = getattr(host.RootWindow, "__del__", None)
		if base:
			base(self)

	def Initialize(self):
		self.board = None
		self.frames = []
		self.buttons = []
		self.texts = []
		self.edits = []
		self.handleText = None
		self.registerEdit = None
		self.registerFrame = None
		self.registerButton = None
		self.visButtons = {}
		self.visibility = "friends"
		self.visDesc = None
		self.hostButton = None
		self.codeButton = None
		self.forEdit = None
		self.forLabel = None
		self.codeText = None
		self.revokeButton = None
		self.shareButton = None
		self.shareWindow = None
		self.joinPin = ""
		self.joinPinCode = ""
		self.guestText = None
		self.guestTexts = []
		self.guestButtons = []
		self.guestNames = []
		self.deleteButton = None
		self.deleteArmedUntil = 0.0
		self.joinEdit = None
		self.friendEdit = None
		self.friendTexts = []
		self.lobbyTexts = []
		self.lobbyButtons = []
		self.lobbyIds = []
		self.leaveButton = None
		self.statusText = None
		self.travelButton = None
		self.travelWindow = None
		self.state = {}
		self.lastSeq = None
		self.nextRead = 0.0
		self.requestId = 0
		self.pendingSince = 0.0
		self.joinedEvent = None
		self.lastJoinedSeq = None
		self.lastList = "public"

	def SetJoinedEvent(self, event):
		# event(login, password, serverName); handed in as host.MemFunc
		self.joinedEvent = event

	# ---- building -----------------------------------------------------

	def __Build(self):
		self.AddFlag("movable")
		self.AddFlag("float")
		self.SetSize(WIDTH, HEIGHT)
		self.board = host.NewBoard(self, WIDTH, HEIGHT, host.Text("title"), host.MemFunc(self.Close))

		# block 1: host a game (online name, visibility, host button; the code
		# line and the guest rows fill the frame while hosting)
		self.__Frame(12, 34, WIDTH - 24, 216)
		self.__Text(20, 40, host.Text("host_title"), False)
		self.handleText = self.__Text(20, 67, "", False)
		self.registerEdit = self.__Edit(186, 64, 100, 24, self.OnRegister)
		self.registerFrame = self.frames[-1]
		self.registerButton = self.__Button(292, 62, 68, host.Text("register"), self.OnRegister)
		self.deleteButton = self.__Button(252, 62, 108, host.Text("delete_account"), self.OnDeleteAccount)
		self.deleteButton.Hide()
		x = 20
		for vis in VISIBILITIES:
			button = self.__Button(x, 96, 80, host.Text("vis_" + vis), self.OnVisibility, vis)
			self.visButtons[vis] = button
			x += 84
		self.visDesc = self.__Text(WIDTH // 2, 126, "", True)
		self.hostButton = self.__Button(20, 146, 120, host.Text("start_host"), self.OnHost)
		self.codeButton = self.__Button(146, 146, 90, host.Text("new_code"), self.OnNewCode)
		self.forLabel = self.__Text(244, 151, host.Text("for_label"), False)
		self.forEdit = self.__Edit(274, 148, 78, 24, self.OnNewCode)
		# code line with "Withdraw" on the right (only while a code is shown)
		self.codeText = self.__Text(20, 177, "", False)
		self.revokeButton = self.__Button(256, 172, 96, host.Text("revoke_code"), self.OnRevokeCode)
		self.revokeButton.SetSize(96, 20)
		self.revokeButton.Hide()
		self.shareButton = self.__Button(188, 172, 64, host.Text("share_code"), self.OnShare)
		self.shareButton.SetSize(64, 20)
		self.shareButton.Hide()
		# guest rows while hosting, each with "Remove"; the joined route otherwise
		for i in range(GUEST_ROWS):
			self.guestTexts.append(self.__Text(20, 198 + i * 18, "", False))
			button = self.__Button(276, 196 + i * 18, 76, host.Text("friend_remove"), self.OnRemoveGuest, i)
			button.SetSize(76, 17)
			button.Hide()
			self.guestButtons.append(button)
		self.guestText = self.__Text(WIDTH // 2, 198, "", True)

		# block 2: join with a code
		y = 218 + SHIFT
		self.__Frame(12, y, WIDTH - 24, 56)
		self.__Text(20, y + 6, host.Text("join_title"), False)
		self.joinEdit = self.__Edit(20, y + 29, 150, JOIN_MAX, self.OnJoin)
		self.__Button(176, y + 26, 84, host.Text("join"), self.OnJoin)
		self.leaveButton = self.__Button(264, y + 26, 88, host.Text("leave"), self.OnLeave)

		# block 3: public games
		y = 280 + SHIFT
		self.__Frame(12, y, WIDTH - 24, 92)
		self.__Text(20, y + 6, host.Text("public_title"), False)
		self.__Button(150, y + 2, 100, host.Text("lan_search"), self.OnLanSearch)
		self.__Button(256, y + 2, 96, host.Text("refresh"), self.OnRefreshLobbies)
		for i in range(LOBBY_ROWS):
			self.lobbyTexts.append(self.__Text(20, y + 34 + i * 20, "", False))
			button = self.__Button(276, y + 30 + i * 20, 76, host.Text("join"), self.OnLobbyJoin, i)
			button.SetSize(76, 18)
			button.Hide()
			self.lobbyButtons.append(button)

		# block 4: friends
		y = 378 + SHIFT
		self.__Frame(12, y, WIDTH - 24, 156)
		self.__Text(20, y + 6, host.Text("vis_friends"), False)
		self.__Text(20, y + 29, host.Text("name_label"), False)
		self.friendEdit = self.__Edit(70, y + 26, 120, 24, self.OnFriendAdd)
		self.__Button(196, y + 24, 76, host.Text("friend_add"), self.OnFriendAdd)
		self.__Button(276, y + 24, 76, host.Text("join"), self.OnFriendJoin)
		self.__Button(20, y + 52, 108, host.Text("friend_accept"), self.OnFriend, "friend_accept")
		self.__Button(132, y + 52, 108, host.Text("friend_remove"), self.OnFriend, "friend_remove")
		self.__Button(244, y + 52, 108, host.Text("friend_block"), self.OnFriendBlock)
		for i in range(FRIEND_ROWS):
			self.friendTexts.append(self.__Text(20, y + 82 + i * 14, "", False))

		# character travel (only when the companion reaches the game database)
		self.travelButton = self.__Button(WIDTH // 2 - 80, 540 + SHIFT, 160, host.Text("travel_button"), self.OnTravel)
		self.travelButton.Hide()
		self.statusText = self.__Text(WIDTH // 2, 570 + SHIFT, "", True)
		self.OnVisibility("friends")
		self.__ApplyState()

	def __Frame(self, x, y, w, h):
		frame = host.NewFrame(self.board, x, y, w, h, False)
		self.frames.append(frame)
		return frame

	def __Text(self, x, y, text, center):
		line = host.NewText(self.board, x, y, text, center, WIDTH - 32)
		self.texts.append(line)
		return line

	def __Edit(self, x, y, w, maxLen, event):
		frame, edit = host.NewEdit(self.board, x, y, w, maxLen, host.MemFunc(event), host.MemFunc(self.Close))
		self.frames.append(frame)
		self.edits.append(edit)
		return edit

	def __Button(self, x, y, w, text, event, *args):
		button = host.NewButton(self.board, x, y, w, text, host.MemFunc(event), args)
		self.buttons.append(button)
		return button

	# ---- lifecycle ----------------------------------------------------

	def Open(self):
		self.nextRead = 0.0
		self.Show()
		self.SetTop()
		self.SetCenterPosition()
		self.__Request("refresh")

	def Close(self):
		for edit in self.edits:
			edit.KillFocus()
		if self.travelWindow:
			self.travelWindow.Close()
		if self.shareWindow:
			self.shareWindow.Close()
		self.Hide()

	def OnPressEscapeKey(self):
		self.Close()
		return True

	@host.WindowDestroy
	def Destroy(self):
		# the cleaner has destroyed the owned widgets already; only the
		# callbacks the buttons keep are dropped here
		for button in self.buttons:
			if button:
				button.Release()
		if self.travelWindow:
			self.travelWindow.Destroy()
		self.travelWindow = None
		if self.shareWindow:
			self.shareWindow.Destroy()
		self.shareWindow = None
		self.joinedEvent = None
		self.ClearDictionary()
		self.Initialize()

	# ---- talking to the companion -------------------------------------

	def __Request(self, action, **values):
		self.requestId += 1
		lines = ["id=%d" % self.requestId, "action=%s" % action]
		for key, value in values.items():
			lines.append("%s=%s" % (key, CleanValue(value)))
		lines.append("end=1")
		try:
			if not os.path.isdir("online"):
				os.makedirs("online")
			f = open(REQUEST_PATH, "w")
			try:
				f.write("\n".join(lines) + "\n")
			finally:
				f.close()
		except (IOError, OSError):
			self.__Status(host.Text("no_companion"))
			return
		self.pendingSince = host.Time()

	def OnUpdate(self):
		self.__CheckJoinLink()
		now = host.Time()
		if now < self.nextRead:
			return
		self.nextRead = now + 0.5
		if self.pendingSince and os.path.exists(REQUEST_PATH) and now - self.pendingSince > COMPANION_TIMEOUT:
			self.pendingSince = 0.0
			self.__Status(host.Text("no_companion"))
		state = ReadKeyValues(STATE_PATH)
		if state is None or state.get("seq") == self.lastSeq:
			return
		self.lastSeq = state.get("seq")
		self.state = state
		if state.get("last_id") == str(self.requestId):
			self.pendingSince = 0.0
		self.__ApplyState()

	def __Status(self, text):
		if self.statusText:
			self.statusText.SetText(text)

	def __Message(self, key):
		if not key or key.startswith(("ok_travel", "ev_travel", "err_travel", "info_travel")):
			return ""	# the travel window shows these
		if key == "ok_joined":
			return host.Text(key, self.state.get("server_name", ""))
		if key == "ok_code":
			minutes = self.__Int("code_minutes", 10)
			uses = self.__Int("code_uses", 1)
			if uses > 1:
				return host.Text("ok_code_multi", uses, minutes)
			return host.Text("ok_code", minutes)
		if host.Has(key):
			return host.Text(key)
		if key.startswith("err_"):
			return host.Text("err_generic", key[4:])
		return ""

	def __Int(self, key, default):
		try:
			return int(self.state.get(key, default))
		except ValueError:
			return default

	def __ApplyState(self):
		st = self.state
		handle = st.get("handle", "")
		if handle:
			self.handleText.SetText(host.Text("online_name", handle))
			self.registerFrame.Hide()
			self.registerButton.Hide()
			self.deleteButton.Show()
		else:
			self.handleText.SetText(host.Text("choose_name"))
			self.registerFrame.Show()
			self.registerButton.Show()
			self.deleteButton.Hide()

		hosting = st.get("status") == "hosting"
		self.hostButton.SetText(host.Text("stop_host") if hosting else host.Text("start_host"))
		if hosting:
			self.OnVisibility(st.get("visibility", self.visibility), True)
			# a code is only made for a game that runs
			self.codeButton.Show()
			self.forLabel.Show()
			self.forEdit.Show()
			ways = [host.Text("reach_" + w.split(":")[0]) for w in st.get("reach", "").split(",") if host.Has("reach_" + w.split(":")[0])]
			if ways:
				self.visDesc.SetText(host.Text("reach", ", ".join(ways)))
			code = st.get("code", "")
			try:
				left = max(0, (int(st.get("code_expires", "0")) - int(st.get("updated", "0")) + 59) // 60)
			except ValueError:
				left = 0
			codeFor = st.get("code_for", "")
			# with "Link + QR" beside it the line has less room
			room = CODE_TEXT_WIDTH if st.get("code_link") else 230
			if code and codeFor:
				self.codeText.SetText(host.Text("code_for_line", codeFor, code, left))
				if self.codeText.GetTextSize()[0] > room:
					self.codeText.SetText(host.Text("code_line", code, left))
			else:
				self.codeText.SetText(host.Text("code_line", code, left) if code else "")
			if code and self.codeText.GetTextSize()[0] > room:
				self.codeText.SetText(host.Text("code_short", code))	# keeps clear of the buttons
			if code:
				self.revokeButton.Show()
			else:
				self.revokeButton.Hide()
			if code and st.get("code_link"):
				self.shareButton.Show()
			else:
				self.shareButton.Hide()
			self.__ApplyShare(host.Text("code_line", code, left) if code else "")
			self.guestText.SetText("")
			self.__ApplyGuests([g for g in st.get("guests", "").split(",") if g])
		else:
			self.codeButton.Hide()
			self.forLabel.Hide()
			self.forEdit.Hide()
			self.codeText.SetText("")
			self.revokeButton.Hide()
			self.shareButton.Hide()
			self.__ApplyShare("")
			self.__ApplyGuests(None)
			route = st.get("route", "")
			joined = st.get("status") == "joined" and host.Has("route_" + route)
			self.guestText.SetText(host.Text("route_" + route) if joined else "")
		if st.get("status") == "joined":
			self.leaveButton.Show()
		else:
			self.leaveButton.Hide()

		if st.get("travel_possible") == "1":
			self.travelButton.Show()
		else:
			self.travelButton.Hide()

		self.__ApplyFriends(st.get("friends", ""))
		self.__ApplyLobbies(st.get("lobbies", None), st.get("lan", None))
		self.__Status(self.__Message(st.get("message", "")))

		if st.get("status") == "joined" and st.get("password") and st.get("seq") != self.lastJoinedSeq and self.joinedEvent:
			# on the login screen: the login fields take it and the companion
			# forgets the password; in the game it waits for the login screen
			# (ConsumePendingJoin)
			self.lastJoinedSeq = st.get("seq")
			self.joinedEvent(st.get("login", ""), st.get("password", ""), st.get("server_name", ""))
			self.__Request("clear_secret")

	def __ApplyShare(self, codeLine):
		# the share window follows the code; without a code it closes
		if not self.shareWindow:
			return
		if codeLine and self.state.get("code_link"):
			self.shareWindow.Apply(self.state, codeLine)
		else:
			self.shareWindow.Close()

	def __CheckJoinLink(self):
		# a pasted invite link becomes its code; the pin of the host's key is
		# kept and sent along, the companion checks it when joining
		if not self.joinEdit:
			return
		text = self.joinEdit.GetText()
		if self.joinPin and text != self.joinPinCode:
			self.joinPin = ""
			self.joinPinCode = ""
		if len(text) <= 16:
			return
		m = LINK_RE.search(text)
		if not m:
			return
		code = (m.group(1) + "-" + m.group(2)).upper()
		self.joinPin = m.group(3).lower()
		self.joinPinCode = code
		self.joinEdit.SetText(code)
		pin = self.joinPin[:16]
		self.__Status(host.Text("link_ok", " ".join([pin[i:i + 4] for i in range(0, 16, 4)])))

	def __JoinCode(self):
		code = self.joinEdit.GetText()
		if code and self.joinPin and code == self.joinPinCode:
			return "%s.%s" % (code, self.joinPin)
		return code

	def __ApplyGuests(self, guests):
		# None: not hosting, the rows are hidden; [] while hosting: "No guests yet."
		self.guestNames = []
		if guests is None:
			for i in range(GUEST_ROWS):
				self.guestTexts[i].SetText("")
				self.guestButtons[i].Hide()
			return
		for i in range(GUEST_ROWS):
			if i < len(guests):
				name = guests[i]
				shown = name[4:] if name.startswith("lan_") else name
				if i == GUEST_ROWS - 1 and len(guests) > GUEST_ROWS:
					self.guestTexts[i].SetText(host.Text("guest_more", shown, len(guests) - GUEST_ROWS))
				else:
					self.guestTexts[i].SetText(host.Text("guest_row", shown))
				self.guestNames.append(name)
				self.guestButtons[i].Show()
			else:
				self.guestTexts[i].SetText(host.Text("no_guests") if i == 0 and not guests else "")
				self.guestButtons[i].Hide()

	def __ApplyFriends(self, text):
		rows = []
		for item in [x for x in text.split(";") if x]:
			parts = item.split(":")
			if len(parts) < 2:
				continue
			name, state = parts[0], parts[1]
			if len(parts) > 2 and parts[2]:
				rows.append(host.Text("st_hosting", name))
			elif state in ("friend", "incoming", "outgoing"):
				rows.append(host.Text("st_" + state, name))
		if not rows:
			rows = [host.Text("no_friends")]
		for i in range(FRIEND_ROWS):
			self.friendTexts[i].SetText(rows[i] if i < len(rows) else "")

	def __ApplyLobbies(self, text, lan):
		# the list shows what was asked last: public games or the home network
		if self.lastList == "lan" and lan is not None:
			text, empty = None, "info_no_lan"
		elif text is not None:
			lan, empty = None, "no_lobbies"
		else:
			return
		self.lobbyIds = []
		rows = []
		if lan is not None:
			for item in [x for x in lan.split(";") if x]:
				parts = item.split("|")
				if len(parts) < 5:
					continue
				self.lobbyIds.append(("lan", "%s:%s" % (parts[0], parts[1])))
				rows.append("%s (%s, %s)" % (parts[2], parts[3], parts[0]))
		else:
			for item in [x for x in text.split(";") if x]:
				parts = item.split("|")
				if len(parts) < 6 or parts[5] != "public":
					continue
				self.lobbyIds.append(("lobby", parts[0]))
				rows.append("%s (%s, %s/%s)" % (parts[1], parts[2], parts[3], parts[4]))
		for i in range(LOBBY_ROWS):
			if i < len(rows):
				self.lobbyTexts[i].SetText(rows[i])
				self.lobbyButtons[i].Show()
			else:
				self.lobbyTexts[i].SetText(host.Text(empty) if i == 0 and not rows else "")
				self.lobbyButtons[i].Hide()

	# ---- buttons ------------------------------------------------------

	def OnRegister(self):
		self.__Request("register", handle=self.registerEdit.GetText())

	def OnVisibility(self, vis, fromState=False):
		if vis not in VISIBILITIES:
			return
		if not fromState and self.state.get("status") == "hosting":
			return	# the kind of a running game stays; stop it to change
		self.visibility = vis
		for key, button in self.visButtons.items():
			button.SetHighlight("gold" if key == vis else "")
		self.visDesc.SetText(host.Text("desc_" + vis))

	def OnHost(self):
		if self.state.get("status") == "hosting":
			self.__Request("stop_host")
		else:
			self.__Request("host", visibility=self.visibility)

	def OnNewCode(self):
		self.__Request("invite", **{"for": self.forEdit.GetText()})

	def OnRevokeCode(self):
		self.__Request("revoke_code")

	def OnShare(self):
		if not self.state.get("code_link"):
			return
		if self.shareWindow is None:
			import uiinvite
			self.shareWindow = uiinvite.InviteWindow()
		x, y = self.GetGlobalPosition()
		self.shareWindow.Open(x + WIDTH + 8, y)
		self.__ApplyState()

	def OnRemoveGuest(self, index):
		if 0 <= index < len(self.guestNames):
			self.__Request("remove_guest", handle=self.guestNames[index])

	def OnDeleteAccount(self):
		# two presses within a few seconds; the window says what happens (no OS dialog)
		now = host.Time()
		if now <= self.deleteArmedUntil:
			self.deleteArmedUntil = 0.0
			self.__Request("delete_account")
		else:
			self.deleteArmedUntil = now + DELETE_CONFIRM_SECONDS
			self.__Status(host.Text("confirm_delete"))

	def OnJoin(self):
		self.__CheckJoinLink()
		code = self.__JoinCode()
		if code:
			self.__Request("join", code=code)

	def OnFriendAdd(self):
		self.__Request("friend_add", handle=self.friendEdit.GetText())

	def OnFriend(self, action):
		self.__Request(action, handle=self.friendEdit.GetText())

	def OnFriendBlock(self):
		name = self.friendEdit.GetText()
		guests = [g for g in self.state.get("guests", "").split(",") if g]
		# a guest of the running game is removed from it as well
		self.__Request("kick" if name in guests else "friend_block", handle=name)

	def OnFriendJoin(self):
		name = self.friendEdit.GetText().lower()
		for item in self.state.get("friends", "").split(";"):
			parts = item.split(":")
			if len(parts) > 2 and parts[0].lower() == name and parts[2]:
				self.__Request("join", lobby=parts[2])
				return
		self.__Status(host.Text("err_lobby_gone"))

	def OnRefreshLobbies(self):
		self.lastList = "public"
		self.__Request("lobbies")

	def OnLanSearch(self):
		self.lastList = "lan"
		self.__Request("lan_search")

	def OnLeave(self):
		self.__Request("leave")

	def OnTravel(self):
		if self.travelWindow is None:
			self.travelWindow = host.TravelWindow()
		if self.travelWindow is None:
			return
		self.travelWindow.SetPosition(self.GetGlobalPosition()[0] + WIDTH + 8, self.GetGlobalPosition()[1])
		self.travelWindow.Open()

	def OnLobbyJoin(self, index):
		if 0 <= index < len(self.lobbyIds):
			kind, target = self.lobbyIds[index]
			if kind == "lan":
				# an invite-only game in the home network takes the code from the code field
				self.__Request("join", lan=target, code=self.__JoinCode())
			else:
				self.__Request("join", lobby=target)


# ---- module level: the window in the game, a join waiting for the login ----

_WINDOW = {"wnd": None}


def CompanionRuns():
	return os.path.exists(STATE_PATH)


def Open():
	"""The system menu in the game (uisystem.py): one window, kept until Destroy()."""
	wnd = _WINDOW["wnd"]
	if wnd is None:
		wnd = OnlineWindow()
		_WINDOW["wnd"] = wnd
	wnd.Open()


def Destroy():
	wnd = _WINDOW["wnd"]
	_WINDOW["wnd"] = None
	if wnd:
		wnd.Destroy()


def ConsumePendingJoin(event):
	"""Login screen: a join made in the game (or before the window opened)
	fills the login fields now; then the companion forgets the password."""
	state = ReadKeyValues(STATE_PATH)
	if not state or state.get("status") != "joined" or not state.get("password"):
		return False
	event(state.get("login", ""), state.get("password", ""), state.get("server_name", ""))
	try:
		f = open(REQUEST_PATH, "w")
		try:
			f.write("id=0\naction=clear_secret\nend=1\n")
		finally:
			f.close()
	except (IOError, OSError):
		pass
	return True
