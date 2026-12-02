# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""The "Share the invite" window beside the "Play online" window (uionline.py,
button "Link + QR" next to the code).

Shows the invite link and its QR code. Both carry the code and the pin of the
host's key; a guest who pastes the whole link into "Join with a code" has the
key checked by the companion. The companion makes the QR matrix and hands it
over in online/state.cfg:

  code_link=https://<service>/join#ABCDE-FGHJK.<32 hex>
  code_qr=<size>:<row hex>.<row hex>...   (1 bit per module, 1 = dark)
  code_pin=abcd ef01 2345 6789            (short check number of the key)

The QR code is drawn with bars (black on white, quiet zone of 2 modules), one
bar per dark run of a row. Imports nothing from the game client except
m2play_host. Python 2.7 and 3.
"""
import m2play_host as host

WIDTH = 340
HEIGHT = 410
MODULE = 3			# pixels per module; version 10 (57 modules) needs 183 px
QUIET = 2
QR_BOX = (57 + 2 * QUIET) * MODULE
QR_TOP = 74
LINK_CHARS = 52		# the link wraps into lines of this many characters
LINK_ROWS = 3


def ParseMatrix(packed):
	"""'<size>:<hex>.<hex>...' -> list of rows (lists of 0/1) or None."""
	try:
		head, rows = packed.split(":", 1)
		size = int(head)
		rows = rows.split(".")
		if size < 21 or size > 177 or len(rows) != size:
			return None
		out = []
		for row in rows:
			bits = bin(int(row, 16))[2:].zfill(len(row) * 4)
			out.append([int(b) for b in bits[:size]])
		return out
	except (ValueError, TypeError):
		return None


class InviteWindow(host.RootWindow):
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
		self.texts = []
		self.buttons = []
		self.qrField = None
		self.qrBars = []
		self.linkTexts = []
		self.codeText = None
		self.keyText = None
		self.statusText = None
		self.link = ""
		self.qr = ""

	def __Build(self):
		self.AddFlag("movable")
		self.AddFlag("float")
		self.SetSize(WIDTH, HEIGHT)
		self.board = host.NewBoard(self, WIDTH, HEIGHT, host.Text("share_title"), host.MemFunc(self.Close))

		self.__Text(WIDTH // 2, 36, host.Text("share_hint1"))
		self.__Text(WIDTH // 2, 52, host.Text("share_hint2"))
		self.frames.append(host.NewFrame(self.board, (WIDTH - QR_BOX) // 2 - 4, QR_TOP - 4, QR_BOX + 8, QR_BOX + 8, False))
		field = host.NewBar(self.board, 0, 0, QR_BOX, QR_BOX, 0xFFFFFFFF)
		field.Hide()
		self.qrField = field

		y = QR_TOP + QR_BOX + 10
		self.codeText = self.__Text(WIDTH // 2, y, "")
		for i in range(LINK_ROWS):
			self.linkTexts.append(self.__Text(WIDTH // 2, y + 18 + i * 14, ""))
		self.keyText = self.__Text(WIDTH // 2, y + 18 + LINK_ROWS * 14 + 4, "")
		self.buttons.append(host.NewButton(self.board, WIDTH // 2 - 70, HEIGHT - 52, 140, host.Text("share_copy"), host.MemFunc(self.OnCopy), ()))
		self.statusText = self.__Text(WIDTH // 2, HEIGHT - 24, "")

	def __Text(self, x, y, text):
		line = host.NewText(self.board, x, y, text, True, WIDTH - 24)
		self.texts.append(line)
		return line

	# ---- state from the online window -----------------------------------

	def Apply(self, state, codeLine):
		"""state: the companion's values; codeLine: the code with the minutes
		left, as the online window shows it."""
		link = state.get("code_link", "")
		qr = state.get("code_qr", "")
		self.codeText.SetText(codeLine)
		pin = state.get("code_pin", "")
		self.keyText.SetText(host.Text("share_key", pin) if pin else "")
		if link != self.link:
			self.link = link
			self.statusText.SetText("")
			rows = [link[i:i + LINK_CHARS] for i in range(0, len(link), LINK_CHARS)][:LINK_ROWS]
			for i in range(LINK_ROWS):
				self.linkTexts[i].SetText(rows[i] if i < len(rows) else "")
		if qr != self.qr:
			self.qr = qr
			self.__DrawQr(ParseMatrix(qr))

	def __DrawQr(self, matrix):
		for bar in self.qrBars:
			bar.Hide()
		self.qrBars = []
		if not matrix:
			self.qrField.Hide()
			return
		size = len(matrix)
		box = (size + 2 * QUIET) * MODULE
		left = (WIDTH - box) // 2
		top = QR_TOP + (QR_BOX - box) // 2
		self.qrField.SetPosition(left, top)
		self.qrField.SetSize(box, box)
		self.qrField.Show()
		ox, oy = left + QUIET * MODULE, top + QUIET * MODULE
		for y in range(size):
			row = matrix[y]
			x = 0
			while x < size:
				if not row[x]:
					x += 1
					continue
				start = x
				while x < size and row[x]:
					x += 1
				self.qrBars.append(host.NewBar(self.board, ox + start * MODULE, oy + y * MODULE, (x - start) * MODULE, MODULE, 0xFF000000))

	# ---- buttons and lifecycle ------------------------------------------

	def OnCopy(self):
		if self.link and host.CopyToClipboard(self.link):
			self.statusText.SetText(host.Text("ok_link_copied"))
		else:
			self.statusText.SetText(host.Text("err_copy"))

	def Open(self, x, y):
		self.SetPosition(x, y)
		self.Show()
		self.SetTop()

	def Close(self):
		self.Hide()

	def OnPressEscapeKey(self):
		self.Close()
		return True

	@host.WindowDestroy
	def Destroy(self):
		for button in self.buttons:
			if button:
				button.Release()
		self.qrBars = []
		self.ClearDictionary()
		self.Initialize()
