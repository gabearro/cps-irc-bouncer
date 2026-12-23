## CPS IRC Bouncer - Client Bridge
##
## Converter utilities shared by TUI and GUI clients for integrating
## with the bouncer daemon. Converts between bouncer protocol messages
## (BouncerMsg/BufferedMessage) and IRC events (IrcEvent).
##
## Usage:
##   import cps/bouncer/bridge
##
## The bridge provides:
## - bouncerMsgToIrcEvent: Convert a bouncer message to an IrcEvent
## - channelStateToIrcEvents: Synthesize IrcEvents from bouncer channel state
## - buildBouncerLine: Encode a BouncerMsg as JSON with a trailing newline
## - discoverBouncer: Re-exported from daemon.nim

import std/[options, tables, strutils]
import cps/irc/protocol
import ./types
import ./protocol

export protocol.BouncerMsg, protocol.BouncerMsgKind
export protocol.parseBouncerMsg, protocol.toJsonLine
export protocol.CommandRoute, protocol.upstreamRoute
export types.ChannelState, types.BufferedMessage

# Re-export discoverBouncer from daemon
import ./daemon
export daemon.discoverBouncer

# ============================================================
# BufferedMessage -> IrcEvent conversion
# ============================================================

proc bouncerMsgToIrcEvent*(data: BufferedMessage, serverName: string,
                           replay = false): Option[IrcEvent] =
  ## Convert a bouncer BufferedMessage to an IrcEvent.
  ## Returns none for unsupported records or historical state changes.
  # The initial snapshot already reflects joins, kicks, modes and nick changes.
  # Native clients feed events directly into their live state machines.
  if replay and data.kind notin ["privmsg", "notice", "action", "system"]:
    return none(IrcEvent)
  let prefix = parsePrefix(data.prefix)

  case data.kind
  of "privmsg":
    result = some(IrcEvent(kind: iekPrivMsg,
      pmSource: data.source,
      pmTarget: data.target,
      pmText: data.text,
      pmPrefix: prefix))
  of "notice":
    result = some(IrcEvent(kind: iekNotice,
      pmSource: data.source,
      pmTarget: data.target,
      pmText: data.text,
      pmPrefix: prefix))
  of "join":
    result = some(IrcEvent(kind: iekJoin,
      joinNick: data.source,
      joinChannel: data.target,
      joinPrefix: prefix))
  of "part":
    result = some(IrcEvent(kind: iekPart,
      partNick: data.source,
      partChannel: data.target,
      partReason: data.text,
      partPrefix: prefix))
  of "quit":
    result = some(IrcEvent(kind: iekQuit,
      quitNick: data.source,
      quitReason: data.text,
      quitPrefix: prefix))
  of "nick":
    result = some(IrcEvent(kind: iekNick,
      nickOld: data.source,
      nickNew: data.text))
  of "kick":
    # The archive stores the human-readable reason followed by the target.
    let marker = data.text.rfind(" (kicked ")
    let annotated = marker >= 0 and data.text.endsWith(")")
    let kickParts = data.text.split(' ', 1)
    let kickedNick = if annotated: data.text[marker + 9 ..< data.text.high] else: kickParts[0]
    let kickReason = if annotated: data.text[0 ..< marker]
                     elif kickParts.len > 1: kickParts[1]
                     else: ""
    result = some(IrcEvent(kind: iekKick,
      kickChannel: data.target,
      kickNick: kickedNick,
      kickBy: data.source,
      kickReason: kickReason))
  of "topic":
    result = some(IrcEvent(kind: iekTopic,
      topicChannel: data.target,
      topicText: data.text,
      topicBy: data.source))
  of "mode":
    # mode: source = who set it, target = channel, text = "+o nick"
    let modeParts = data.text.split(' ', 1)
    let changes = if modeParts.len > 0: modeParts[0] else: ""
    var params: seq[string] = @[]
    if modeParts.len > 1:
      params = modeParts[1].split(' ')
    result = some(IrcEvent(kind: iekMode,
      modeTarget: data.target,
      modeChanges: changes,
      modeParams: params))
  of "action":
    result = some(IrcEvent(kind: iekCtcp,
      ctcpSource: data.source,
      ctcpTarget: data.target,
      ctcpCommand: "ACTION",
      ctcpArgs: data.text,
      ctcpPrefix: prefix))
  of "dcc-chat":
    let fields = data.text.split('\t')
    if fields.len != 2 or data.source.len == 0: return none(IrcEvent)
    try:
      let ip = parseBiggestUInt(fields[0])
      let port = parseInt(fields[1])
      if ip notin 1'u64 .. uint32.high.uint64 or port notin 1 .. 65535: return none(IrcEvent)
      result = some(IrcEvent(kind: iekDccChat, dccSource: data.source,
        dccInfo: DccInfo(kind: "CHAT", filename: "chat", ip: uint32(ip), port: port, filesize: -1)))
    except ValueError:
      return none(IrcEvent)
  of "dcc":
    # Only live, direct DCC SEND offers have a usable endpoint. The replay
    # guard above excludes stale offers, including old reverse-DCC tokens.
    let fields = data.text.split('\t')
    if fields.len notin 4 .. 5 or fields[0].len == 0: return none(IrcEvent)
    try:
      let ip = parseBiggestUInt(fields[1])
      let port = parseInt(fields[2])
      let size = parseBiggestInt(fields[3])
      if ip == 0 or ip > uint32.high.uint64 or port notin 1 .. 65535 or size < -1:
        return none(IrcEvent)
      result = some(IrcEvent(kind: iekDccSend, dccSource: data.source,
        dccInfo: DccInfo(kind: "SEND", filename: fields[0], ip: uint32(ip),
          port: port, filesize: size, token: if fields.len == 5: fields[4] else: "")))
    except ValueError:
      return none(IrcEvent)
  of "numeric":
    # Old bouncers only sent a flat text rendering. New ones also keep IRC
    # parameter boundaries in raw, including trailing spaces in real names.
    let numeric = parseIrcMessage(if data.raw.len > 0: data.raw else: data.text)
    if numeric.command.len in 1 .. 3 and numeric.command.allCharsInSet(Digits):
      result = some(IrcEvent(kind: iekNumeric,
        numCode: parseInt(numeric.command), numParams: numeric.params,
        numPrefix: parsePrefix(data.source)))
  of "system":
    # System messages become notices from the bouncer
    result = some(IrcEvent(kind: iekNotice,
      pmSource: "bouncer",
      pmTarget: data.target,
      pmText: data.text,
      pmPrefix: IrcPrefix(raw: "bouncer", nick: "bouncer")))
  else:
    result = none(IrcEvent)

  if result.isSome:
    result.get().msgTime = data.serverTime

# ============================================================
# ChannelState -> synthetic IrcEvents
# ============================================================

proc channelStateToIrcEvents*(serverNick: string, channels: seq[ChannelState]): seq[IrcEvent] =
  ## Convert bouncer server_state channels to synthetic IrcEvents.
  ## Generates: iekJoin for each channel, iekTopic (332) for topic,
  ## and iekNumeric (353 + 366) for user lists.
  result = @[]
  for ch in channels:
    # Synthesize a join event for us
    result.add(IrcEvent(kind: iekJoin,
      joinNick: serverNick,
      joinChannel: ch.name,
      joinPrefix: IrcPrefix(nick: serverNick)))

    # Synthesize topic if present
    if ch.topic.len > 0:
      result.add(IrcEvent(kind: iekTopic,
        topicChannel: ch.name,
        topicText: ch.topic,
        topicBy: ch.topicSetBy))

    # Synthesize NAMES list (353 + 366)
    # Build a single NAMES line with all users and their prefixes
    var namesLine: seq[string] = @[]
    for nick, prefix in ch.users:
      namesLine.add(prefix & nick)
    if namesLine.len > 0:
      result.add(IrcEvent(kind: iekNumeric,
        numCode: 353,
        numParams: @[serverNick, "=", ch.name, namesLine.join(" ")]))
      result.add(IrcEvent(kind: iekNumeric,
        numCode: 366,
        numParams: @[serverNick, ch.name, "End of /NAMES list."]))

# ============================================================
# Send helper (non-CPS, synchronous for fire-and-forget commands)
# ============================================================

proc buildBouncerLine*(msg: BouncerMsg): string =
  ## Build a JSON line string for a BouncerMsg (with trailing newline).
  msg.toJsonLine() & "\n"
