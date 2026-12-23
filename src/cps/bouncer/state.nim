## CPS IRC Bouncer - State Tracking
##
## Processes IrcEvent stream and maintains per-server channel/user state.
## Returns BufferedMessages for events that should be stored and forwarded.

import std/[tables, times, strutils, sets]
import cps/irc/protocol
import ./types

# ============================================================
# Case-insensitive channel name helpers
# ============================================================

proc nameKey(server: ServerState, name: string): string {.inline.} =
  ircFold(name, server.isupport.caseMappingOf)

proc parseNamesUser(server: ServerState, entry: string): (string, string) =
  # Both multi-prefix and userhost-in-names can be active at once.
  let symbols = server.isupport.membershipPrefixes.symbols
  var start = 0
  while start < entry.len and entry[start] in symbols: inc start
  let host = entry.find('!', start)
  result = (entry[start ..< (if host < 0: entry.len else: host)], entry[0 ..< start])

proc roster(server: ServerState, key: string): var RosterIndex =
  if key notin server.rosters:
    var index: RosterIndex
    for nick in server.channels[key].users.keys:
      index.displayNicks[server.nameKey(nick)] = nick
    server.rosters[key] = move(index)
  server.rosters[key]

proc updateUser(server: ServerState, key, nick, prefix: string) =
  if nick.len == 0: return
  let lower = server.nameKey(nick)
  let old = server.roster(key).displayNicks.getOrDefault(lower)
  if old.len > 0 and old != nick: server.channels[key].users.del(old)
  server.rosters[key].displayNicks[lower] = nick
  if server.rosters[key].receivingNames:
    server.rosters[key].unmatched.excl(lower)
  server.channels[key].users[nick] = prefix

proc removeUser(server: ServerState, key, nick: string) =
  let lower = server.nameKey(nick)
  var display: string
  if server.roster(key).displayNicks.pop(lower, display):
    server.channels[key].users.del(display)
    server.rosters[key].unmatched.excl(lower)

proc startNames(server: ServerState, key: string) =
  # Prune stale entries only at 366. A client attaching between 353 chunks
  # still sees the previous members, and joins during a refresh survive.
  if server.roster(key).receivingNames: return
  server.rosters[key].receivingNames = true
  for nick in server.rosters[key].displayNicks.keys:
    server.rosters[key].unmatched.incl(nick)

proc finishNames(server: ServerState, key: string) =
  if key notin server.rosters or not server.rosters[key].receivingNames: return
  for lower in server.rosters[key].unmatched:
    var display: string
    if server.rosters[key].displayNicks.pop(lower, display):
      server.channels[key].users.del(display)
  server.rosters[key].unmatched.clear()
  server.rosters[key].receivingNames = false

proc rememberChannel(server: ServerState, channel: string) =
  # Keep a session's confirmed memberships through a network reconnect.
  # The persisted startup autojoin list belongs to the user configuration.
  if server.client == nil: return
  for joined in server.client.config.autoJoinChannels:
    if sameIrcName(joined, channel, server.isupport.caseMappingOf): return
  server.client.config.autoJoinChannels.add(channel)

proc forgetChannel(server: ServerState, channel: string) =
  if server.client == nil: return
  for i in countdown(server.client.config.autoJoinChannels.high, 0):
    if sameIrcName(server.client.config.autoJoinChannels[i], channel, server.isupport.caseMappingOf):
      server.client.config.autoJoinChannels.delete(i)

proc removeChannel*(server: ServerState, key: string) =
  server.forgetChannel(key)
  server.channels.del(key)
  server.rosters.del(key)

proc changePrefix(server: ServerState, key, nick: string, changed: char, adding: bool) =
  let display = server.roster(key).displayNicks.getOrDefault(server.nameKey(nick))
  if display.len == 0: return
  let old = server.channels[key].users[display]
  let prefixes = server.isupport.membershipPrefixes.symbols
  var updated = ""
  for symbol in prefixes:
    if (symbol == changed and adding) or (symbol != changed and symbol in old):
      updated.add(symbol)
  server.channels[key].users[display] = updated

# ============================================================
# Create BufferedMessage from IrcEvent
# ============================================================

proc makeBufferedMessage*(server: ServerState, kind, source, target, text: string,
                          tags: Table[string, string] = initTable[string, string](),
                          prefix: string = "", raw: string = ""): BufferedMessage =
  ## Create a BufferedMessage with a fresh ID and timestamp.
  server.nextMsgId += 1
  result = BufferedMessage(
    id: server.nextMsgId,
    timestamp: epochTime(),
    serverTime: tags.getOrDefault("time", ""),
    kind: kind,
    source: source,
    target: target,
    text: text,
    prefix: prefix,
    tags: tags,
    raw: raw,
  )

# ============================================================
# Event processing
# ============================================================

proc processEvent*(server: ServerState, evt: IrcEvent): seq[BufferedMessage] =
  ## Process an IrcEvent, update server state, and return messages to buffer/forward.
  ## Returns empty seq for events that only update state without producing messages.
  result = @[]
  # Attached clients replay the bouncer's own buffer. Never broadcast server
  # history as a new message or append it to the buffer a second time.
  if evt.historyTarget.len > 0: return

  case evt.kind
  of iekConnected:
    server.connected = true
    if server.client != nil:
      server.currentNick = server.client.currentNick
      server.enabledCaps = server.client.enabledCaps
      server.multiline = server.client.multilineLimits()
      server.isupport = server.client.isupport
    result.add(makeBufferedMessage(server, "system", "", "",
      "Connected to " & server.name))

  of iekDisconnected:
    server.connected = false
    server.enabledCaps.setLen(0)
    server.multiline = MultilineLimits()
    server.rosters.clear()
    server.isAway = false
    # Clear users from all channels (they may have changed during disconnect)
    for key in server.channels.keys:
      server.channels[key].users = initTable[string, string]()
    result.add(makeBufferedMessage(server, "system", "", "",
      "Disconnected: " & evt.reason))

  of iekCap:
    if server.client != nil:
      server.enabledCaps = server.client.enabledCaps
      server.multiline = server.client.multilineLimits()

  of iekPrivMsg:
    # Update last activity for detach-after tracking
    let recipient = if server.isupport == nil: evt.pmTarget
                    else: channelRecipient(evt.pmTarget, server.isupport.chanTypes, server.isupport.statusMsg)
    let pmKey = server.trackedChannelKey(recipient)
    if pmKey in server.channels:
      server.channels[pmKey].lastActivity = epochTime()
    result.add(makeBufferedMessage(server, "privmsg",
      evt.pmSource, recipient, evt.pmText,
      prefix = evt.pmPrefix.raw))

  of iekNotice:
    let recipient = if server.isupport == nil: evt.pmTarget
                    else: channelRecipient(evt.pmTarget, server.isupport.chanTypes, server.isupport.statusMsg)
    let nKey = server.trackedChannelKey(recipient)
    if nKey in server.channels:
      server.channels[nKey].lastActivity = epochTime()
    result.add(makeBufferedMessage(server, "notice",
      evt.pmSource, recipient, evt.pmText,
      prefix = evt.pmPrefix.raw))

  of iekJoin:
    let key = server.trackedChannelKey(evt.joinChannel)
    if sameIrcName(evt.joinNick, server.currentNick, server.isupport.caseMappingOf):
      server.rememberChannel(evt.joinChannel)
      if key notin server.channels:
        server.channels[key] = ChannelState(name: evt.joinChannel,
          detachPolicy: defaultDetachPolicy(), lastActivity: epochTime())
    if key in server.channels:
      server.updateUser(key, evt.joinNick, "")
    result.add(makeBufferedMessage(server, "join",
      evt.joinNick, evt.joinChannel, "",
      prefix = evt.joinPrefix.raw))

  of iekPart:
    let key = server.trackedChannelKey(evt.partChannel)
    if sameIrcName(evt.partNick, server.currentNick, server.isupport.caseMappingOf):
      # Self-part: remove channel
      server.removeChannel(key)
    else:
      if key in server.channels:
        server.removeUser(key, evt.partNick)
    result.add(makeBufferedMessage(server, "part",
      evt.partNick, evt.partChannel, evt.partReason,
      prefix = evt.partPrefix.raw))

  of iekKick:
    let key = server.trackedChannelKey(evt.kickChannel)
    if sameIrcName(evt.kickNick, server.currentNick, server.isupport.caseMappingOf):
      server.removeChannel(key)
    else:
      if key in server.channels:
        server.removeUser(key, evt.kickNick)
    result.add(makeBufferedMessage(server, "kick",
      evt.kickBy, evt.kickChannel, evt.kickReason & " (kicked " & evt.kickNick & ")"))

  of iekQuit:
    # Remove user from all channels
    for key in server.channels.keys:
      server.removeUser(key, evt.quitNick)
    result.add(makeBufferedMessage(server, "quit",
      evt.quitNick, "", evt.quitReason,
      prefix = evt.quitPrefix.raw))

  of iekNick:
    # Rename user in all channels
    for key in server.channels.keys:
      let display = server.roster(key).displayNicks.getOrDefault(server.nameKey(evt.nickOld))
      if display.len > 0:
        let prefix = server.channels[key].users[display]
        server.removeUser(key, evt.nickOld)
        server.updateUser(key, evt.nickNew, prefix)
    if sameIrcName(evt.nickOld, server.currentNick, server.isupport.caseMappingOf):
      server.currentNick = evt.nickNew
    result.add(makeBufferedMessage(server, "nick",
      evt.nickOld, "", evt.nickNew))

  of iekTopic:
    let key = server.trackedChannelKey(evt.topicChannel)
    if key in server.channels:
      server.channels[key].topic = evt.topicText
      server.channels[key].topicSetBy = evt.topicBy
      server.channels[key].topicSetAt = $epochTime()
    result.add(makeBufferedMessage(server, "topic",
      evt.topicBy, evt.topicChannel, evt.topicText))

  of iekMode:
    let key = server.trackedChannelKey(evt.modeTarget)
    if key in server.channels:
      # Track channel mode changes (simplified — just store the modes string)
      server.channels[key].modes = evt.modeChanges
      for change in server.isupport.membershipChanges(evt.modeChanges, evt.modeParams):
        server.changePrefix(key, change.nick, change.symbol, change.adding)
    result.add(makeBufferedMessage(server, "mode",
      evt.modeTarget, evt.modeTarget, evt.modeChanges & " " & evt.modeParams.join(" ")))

  of iekNumeric:
    if evt.numCode == RPL_ISUPPORT:
      if server.isupport == nil: server.isupport = newISupport()
      let oldMapping = server.isupport.caseMappingOf
      server.isupport.updateIsupport(evt.numParams)
      if oldMapping != server.isupport.caseMappingOf: server.rosters.clear()
    case evt.numCode
    of 353:  # RPL_NAMREPLY
      # :server 353 nick = #channel :@op +voice user
      if evt.numParams.len >= 3:
        let channel = evt.numParams[2]
        let key = server.trackedChannelKey(channel)
        if key in server.channels:
          server.startNames(key)
          let namesStr = if evt.numParams.len > 3: evt.numParams[3] else: ""
          for entry in namesStr.split(' '):
            if entry.len > 0:
              let (nick, prefix) = server.parseNamesUser(entry)
              if nick.len > 0:
                server.updateUser(key, nick, prefix)
      # Don't buffer NAMES reply

    of 366:  # RPL_ENDOFNAMES
      if evt.numParams.len >= 2:
        server.finishNames(server.trackedChannelKey(evt.numParams[1]))

    of 331:  # RPL_NOTOPIC
      if evt.numParams.len >= 2:
        let key = server.trackedChannelKey(evt.numParams[1])
        if key in server.channels:
          server.channels[key].topic = ""
          server.channels[key].topicSetBy = ""
          server.channels[key].topicSetAt = ""

    of 332:  # RPL_TOPIC
      if evt.numParams.len >= 3:
        let channel = evt.numParams[1]
        let key = server.trackedChannelKey(channel)
        if key in server.channels:
          server.channels[key].topic = evt.numParams[2]
      # Don't buffer (we buffer iekTopic instead)

    of 333:  # RPL_TOPICWHOTIME
      if evt.numParams.len >= 4:
        let channel = evt.numParams[1]
        let key = server.trackedChannelKey(channel)
        if key in server.channels:
          server.channels[key].topicSetBy = evt.numParams[2]
          server.channels[key].topicSetAt = evt.numParams[3]

    else:
      # Preserve command replies (WHOIS, LIST, MOTD, errors, etc.) in the
      # server console so attached clients remain full IRC clients.
      # Preserve the trailing parameter boundary for native WHOIS and LIST.
      let raw = formatIrcMessage(align($evt.numCode, 3, '0'), evt.numParams)
      result.add(makeBufferedMessage(server, "numeric", evt.numPrefix.raw, "",
        $evt.numCode & " " & evt.numParams.join(" "), raw = raw[0 ..< raw.len - 2]))

  of iekCtcp:
    if evt.ctcpCommand == "ACTION":
      result.add(makeBufferedMessage(server, "action",
        evt.ctcpSource, evt.ctcpTarget, evt.ctcpArgs,
        prefix = evt.ctcpPrefix.raw))
    else:
      result.add(makeBufferedMessage(server, "ctcp",
        evt.ctcpSource, evt.ctcpTarget,
        evt.ctcpCommand & (if evt.ctcpArgs.len > 0: " " & evt.ctcpArgs else: ""),
        prefix = evt.ctcpPrefix.raw))

  of iekDccSend:
    # A compact, durable offer record. The HTTP control plane turns this into
    # a managed download and keeps the IRC socket owned by the bouncer.
    result.add(makeBufferedMessage(server, "dcc", evt.dccSource, "",
      evt.dccInfo.filename & "\t" & $evt.dccInfo.ip & "\t" &
      $evt.dccInfo.port & "\t" & $evt.dccInfo.filesize & "\t" & evt.dccInfo.token))

  of iekDccChat:
    # Native clients need both parts of the live CHAT endpoint.
    result.add(makeBufferedMessage(server, "dcc-chat", evt.dccSource, "",
      $evt.dccInfo.ip & "\t" & $evt.dccInfo.port))

  of iekDccAccept, iekDccResume:
    result.add(makeBufferedMessage(server, "dcc-control", evt.dccSource, "",
      evt.dccInfo.kind & " " & evt.dccInfo.filename & " " & $evt.dccInfo.port))

  of iekAway:
    if sameIrcName(evt.awayNick, server.currentNick, server.isupport.caseMappingOf):
      server.isAway = evt.awayMessage.len > 0
    result.add(makeBufferedMessage(server, "away", evt.awayNick, "", evt.awayMessage))

  of iekInvite:
    result.add(makeBufferedMessage(server, "invite", evt.inviteNick,
      evt.inviteChannel, "invited you to " & evt.inviteChannel))

  of iekChghost:
    result.add(makeBufferedMessage(server, "chghost", evt.chghostNick, "",
      evt.chghostNewUser & "@" & evt.chghostNewHost))

  of iekSetname:
    result.add(makeBufferedMessage(server, "setname", evt.setnameNick, "",
      evt.setnameRealname))

  of iekAccount:
    result.add(makeBufferedMessage(server, "account", evt.accountNick, "",
      evt.accountName))

  of iekStandardReply:
    result.add(makeBufferedMessage(server, evt.srLevel.toLowerAscii(),
      evt.srCommand, "", evt.srCode & " " & evt.srDescription))

  of iekChannelRename:
    let oldKey = server.trackedChannelKey(evt.renameOld)
    let newKey = server.trackedChannelKey(evt.renameNew)
    if oldKey in server.channels:
      server.forgetChannel(evt.renameOld)
      server.rememberChannel(evt.renameNew)
      var channel = server.channels[oldKey]
      server.channels.del(oldKey)
      var index: RosterIndex
      if server.rosters.pop(oldKey, index):
        server.rosters[newKey] = move(index)
      channel.name = evt.renameNew
      server.channels[newKey] = channel
    result.add(makeBufferedMessage(server, "rename", "", evt.renameNew,
      evt.renameOld & " → " & evt.renameNew &
      (if evt.renameReason.len > 0: " — " & evt.renameReason else: "")))

  else:
    discard  # Other events don't update state or produce buffered messages

  if evt.msgTime.len > 0:
    for message in result.mitems:
      message.serverTime = evt.msgTime
