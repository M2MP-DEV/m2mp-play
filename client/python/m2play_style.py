# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Default look of the Play Together windows: a bordered frame and a text
button, drawn with plain bars so that no picture files are needed.

This is the stock implementation behind m2play_host.Frame and
m2play_host.ActionButton. A client with its own look hands its own classes to
m2play_host.Configure(Frame=..., ActionButton=...) instead; the windows use
only the calls listed here.

Needs the client's `ui` module (ui.Window, ui.Bar, ui.TextLine). A button keeps
its callback strongly: pass it a function wrapped with m2play_host.MemFunc,
never a bound method of the window that owns the button.
Python 2.7 and 3.
"""
import ui

BORDER = 0xFF555555
FILL = 0xEE181818
FILL_HOVER = 0xFF303030
FILL_DOWN = 0xFF404040
HIGHLIGHT = {"green": 0xFF50A050, "red": 0xFFB05050, "gold": 0xFFC8A04A, "yellow": 0xFF9A8A45, "white": 0xFFFFFFFF}


class Frame(ui.Window):
	"""A rectangle with a 1 pixel border. SetHighlight(name) colours the border
	("green", "red", "gold", "yellow", "white"; anything else resets it)."""

	def __init__(self):
		ui.Window.__init__(self)
		self.border = ui.Bar()
		self.border.SetParent(self)
		self.border.AddFlag("not_pick")
		self.border.SetColor(BORDER)
		self.border.Show()
		self.fill = ui.Bar()
		self.fill.SetParent(self)
		self.fill.AddFlag("not_pick")
		self.fill.SetPosition(1, 1)
		self.fill.SetColor(FILL)
		self.fill.Show()

	def SetSize(self, width, height):
		ui.Window.SetSize(self, width, height)
		self.border.SetSize(width, height)
		self.fill.SetSize(max(0, width - 2), max(0, height - 2))

	def SetHighlight(self, state):
		self.border.SetColor(HIGHLIGHT.get(state, BORDER))


class ActionButton(Frame):
	"""A frame with a centred label that calls callback(*args) on a click.
	Calls used by the windows: SetText, SetWidth, SetSize, SetPosition, Show,
	Hide, SetHighlight, Release; the label is the attribute `label`."""

	def __init__(self, text, callback, args):
		Frame.__init__(self)
		self.callback = callback
		self.args = args
		self.pressed = False
		self.label = ui.TextLine()
		self.label.SetParent(self)
		self.label.AddFlag("not_pick")
		self.label.SetHorizontalAlignCenter()
		self.label.SetVerticalAlignCenter()
		self.label.SetText(text)
		self.label.Show()
		self.SetSize(self.label.GetTextSize()[0] + 24, 24)

	def SetSize(self, width, height):
		Frame.SetSize(self, width, height)
		label = getattr(self, "label", None)
		if label is not None:
			label.SetPosition(width // 2, height // 2)

	def SetWidth(self, width):
		self.SetSize(width, self.GetHeight())

	def SetText(self, text):
		self.label.SetText(text)

	def OnMouseOverIn(self):
		self.fill.SetColor(FILL_DOWN if self.pressed else FILL_HOVER)

	def OnMouseOverOut(self):
		self.pressed = False
		self.fill.SetColor(FILL)

	def OnMouseLeftButtonDown(self):
		self.pressed = True
		self.fill.SetColor(FILL_DOWN)
		return True

	def OnMouseLeftButtonUp(self):
		pressed, self.pressed = self.pressed, False
		self.fill.SetColor(FILL_HOVER)
		if pressed and self.callback:
			self.callback(*self.args)
		return True

	def Release(self):
		self.callback = None
		self.args = ()
