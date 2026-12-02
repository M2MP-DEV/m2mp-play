# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""English texts of the Play Together windows (uionline.py, uiinvite.py).

Text(key, *args) returns the text for a key, filled with args (printf style).
An embedding program adds other languages without editing this file:

  online_text.SetTexts({"title": "Jouer en ligne", ...})   # replaces single keys
  online_text.SetLookup(my_function)                       # my_function(key) -> text or None

A key without a text is shown as the key itself, so a missing translation is
visible and never raises. Python 2.7 and 3.
"""

_TEXTS = {
	'title': 'Play online',
	'button': 'Online',
	'travel_button': 'Character travel',
	'online_name': 'Online name: %s',
	'choose_name': 'Choose an online name:',
	'register': 'Sign up',
	'host_title': 'Host a game',
	'vis_private': 'Private',
	'vis_friends': 'Friends',
	'vis_invite': 'Invite only',
	'vis_public': 'Public',
	'desc_private': 'Only the player you name gets in.',
	'desc_friends': 'Your friends see the game and join.',
	'desc_invite': 'Anyone with your code joins.',
	'desc_public': 'Everyone sees the game and joins.',
	'start_host': 'Start hosting',
	'stop_host': 'Stop hosting',
	'new_code': 'New code',
	'for_label': 'For:',
	'code_line': 'Code: %s (%d min left)',
	'guests': 'Guests: %s',
	'join_title': 'Join with a code',
	'join': 'Join',
	'name_label': 'Name:',
	'friend_add': 'Add',
	'friend_accept': 'Accept',
	'friend_remove': 'Remove',
	'friend_block': 'Block',
	'st_friend': '%s: friend',
	'st_incoming': '%s: wants to be your friend',
	'st_outgoing': '%s: request sent',
	'st_hosting': '%s: hosts a game',
	'no_friends': 'No friends yet.',
	'public_title': 'Public games',
	'refresh': 'Refresh',
	'no_lobbies': 'No public games right now.',
	'no_companion': 'The online companion is not running. Start the game from the launcher.',
	'ok_registered': 'Signed up.',
	'ok_hosting': 'Your game is open.',
	'ok_stopped': 'Hosting ended. Guest access is locked again.',
	'ok_code': 'New code: it works once, for %d minutes.',
	'ok_code_multi': 'New code: it works for %d guests, for %d minutes.',
	'code_for_line': 'Code for %s: %s (%d min left)',
	'revoke_code': 'Withdraw',
	'ok_code_revoked': 'Code withdrawn. It no longer works.',
	'err_service_old': 'The online service is out of date: a new code works only after the old one has expired.',
	'err_not_hosting': 'Start hosting first.',
	'no_guests': 'No guests yet.',
	'guest_row': 'Guest: %s',
	'guest_more': 'Guest: %s and %d more',
	'ok_removed': 'Guest removed. Their access is locked.',
	'err_unknown_guest': 'This player is not your guest.',
	'delete_account': 'Delete account',
	'confirm_delete': 'Press Delete account again to delete your online name and friends for good.',
	'ok_account_deleted': 'Online account deleted. Your world and characters stay.',
	'ok_guest': 'A guest has joined.',
	'ok_joined': 'Joined: pick "Online: %s" in the server list.',
	'info_joining': 'Waiting for the host...',
	'ok_friend_add': 'Friend request sent.',
	'ok_friend_accept': 'You are friends now.',
	'ok_friend_remove': 'Removed.',
	'ok_friend_block': 'Blocked.',
	'ok_kick': 'Guest removed and blocked.',
	'err_no_service': 'The online service cannot be reached.',
	'err_handle_taken': 'This name is taken.',
	'err_bad_handle': 'Name: 3 to 24 letters, digits or _.',
	'err_bad_code': 'This code is wrong, used or expired.',
	'err_lobby_gone': 'This game is closed.',
	'err_not_allowed': 'You may not join this game.',
	'err_lobby_full': 'This game is full.',
	'err_timeout': 'The host did not answer.',
	'err_denied': 'The host turned you down.',
	'err_not_registered': 'Choose an online name first.',
	'err_rate_limited': 'Too many tries. Wait a moment.',
	'err_unknown_handle': 'No player with this name.',
	'err_private_needs_handle': "A private game needs the guest's name.",
	'err_no_server': 'Hosting needs the server on this computer.',
	'leave': 'Leave',
	'lan_search': 'Home network',
	'info_no_lan': 'No games in the home network.',
	'ok_lan': 'Games in the home network found.',
	'ok_left': 'You left the game. Your own world works again.',
	'reach': 'Reachable: %s',
	'reach_lan': 'home network',
	'reach_ipv6': 'IPv6',
	'reach_ipv4': 'port sharing',
	'reach_relay': 'relay',
	'route_lan': 'Connected through the home network.',
	'route_ipv6': 'Connected directly (IPv6).',
	'route_ipv4': 'Connected directly (port sharing).',
	'route_relay': 'Connected through the relay (a bit slower).',
	'err_ports_busy': 'Your own world uses the same ports. Stop it first.',
	'err_no_route': 'No way to reach the host was found.',
	'err_no_host': 'The host in the home network does not answer.',
	'err_generic': 'Something went wrong (%s).',
	'share_code': 'Link + QR',
	'code_short': 'Code: %s',
	'share_title': 'Share the invite',
	'share_hint1': 'Send the link, or let a friend scan the QR code.',
	'share_hint2': 'The whole link also checks your key.',
	'share_key': 'Your key: %s',
	'share_copy': 'Copy link',
	'ok_link_copied': 'Link copied: paste it into a message.',
	'err_copy': 'Copying did not work. Write the link down.',
	'link_ok': "Invite link: the host's key %s is checked.",
	'err_pin_mismatch': "Stopped: the host's key does not match the link.",
	'err_bad_link': 'Incomplete link: copy all of it, or type the code.',
	'tr_send_title': 'Send my character',
	'tr_char_label': 'Character:',
	'tr_code_label': 'Travel code:',
	'tr_send': 'Send',
	'tr_send_hint': "The other server's owner gives you the code.",
	'tr_take_title': "Take in a guest's character",
	'tr_player_label': 'Player:',
	'tr_code_visit': 'Visit code',
	'tr_code_move': 'Move code',
	'tr_code_line': 'Travel code for %s: %s (%d min left)',
	'tr_list_title': 'On the way and visiting',
	'tr_none': 'No character is travelling.',
	'tr_st_outbound': '%s: on the way to %s',
	'tr_st_inbound': '%s: arriving from %s',
	'tr_st_away': '%s: visiting %s',
	'tr_st_moved': '%s: moved to %s',
	'tr_st_visiting': '%s: guest from %s',
	'tr_recall': 'Call back',
	'tr_cancel': 'Stop travel',
	'tr_home': 'Send home',
}

_extra = {}
_lookup = [None]


def SetTexts(texts):
	"""Replace or add texts: a dict of key -> text."""
	_extra.update(texts)


def SetLookup(function):
	"""A function(key) -> text or None, asked before the built-in texts.
	None removes it."""
	_lookup[0] = function


def _find(key):
	if _lookup[0] is not None:
		text = _lookup[0](key)
		if text is not None:
			return text
	if key in _extra:
		return _extra[key]
	return _TEXTS.get(key)


def Text(key, *args):
	text = _find(key)
	if text is None:
		return key
	if args:
		try:
			return text % args
		except (TypeError, ValueError):
			fallback = _TEXTS.get(key)
			try:
				return fallback % args if fallback is not None else text
			except (TypeError, ValueError):
				return text
	return text


def Has(key):
	return _find(key) is not None
