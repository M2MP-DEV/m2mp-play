# Privacy notice (template)

Template for operators of a matchmaking service. Replace every `<placeholder>`, check the text against your own setup and have it
reviewed for your jurisdiction. It is not legal advice.

## 1. Controller

<name of the operator>, <postal address>, <e-mail address>

## 2. Purpose and legal basis

The service lets players find each other and set up a connection for a game session. Legal basis: performance of the service the
player asks for (Art. 6(1)(b) GDPR) and our interest in a secure, working service (Art. 6(1)(f) GDPR).

## 3. What we process

- Account: a chosen handle and the public key of the player's installation. No password, no e-mail address.
- Friends and blocked handles of the account.
- Lobby data while a game is open: lobby name, visibility, number of players, game version.
- Invite codes (stored only as a hash) and join requests.
- Relay data: while a connection runs through the service, encrypted messages are held temporarily. We cannot read their content.
- Usage counters for abuse protection, based on a hash of the IP address that changes daily. The IP address itself is not stored.
- Web server log: <describe what your web server logs and for how long, or state that nothing is logged>.

## 4. Retention

- Relay messages are deleted when collected; a relay channel ends 10 minutes after its last message.
- Lobbies disappear within 90 seconds after the last signal of the host.
- Join requests and invite codes expire after at most 15 minutes.
- Accounts are deleted after <365> days without use, or at once when the player deletes the account in the game.
- Rate-limit counters are deleted after one day.

## 5. Recipients

<hosting provider> hosts the service as processor. No other recipients. No transfer to third countries: <state the location of the server>.

## 6. Your rights

Access, rectification, erasure, restriction, objection and data portability under Articles 15 to 21 GDPR; contact: <e-mail address>.
You can delete your account yourself in the game. You may complain to the supervisory authority: <authority and address>.

## 7. Security

Requests are signed with the key of the installation, answers with the key of the service, and the game channel between players is
end-to-end encrypted. Transport to the service uses HTTPS.
