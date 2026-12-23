## CPS IRC Bouncer - Client Server
##
## Unix socket accept loop for bouncer clients. Handles handshake,
## state sync, message replay, command routing, and live event broadcast.

import std/[tables, strutils]
import cps/runtime
import cps/transform
import cps/eventloop
import cps/io/streams
import cps/io/unix
import cps/io/buffered
import cps/io/timeouts
import cps/concurrency/taskgroup
import ./types
import ./protocol
import ./buffer
from ./state import removeChannel
import ./bouncerserv
import ./search

# ============================================================
# Table iteration helpers (CPS procs can't iterate Tables directly)
# ============================================================

proc getServerNames*(bouncer: Bouncer): seq[string] =
  result = @[]
  for name in bouncer.servers.keys:
    result.add(name)

proc getServerList*(bouncer: Bouncer): seq[ServerState] =
  result = @[]
  for name, server in bouncer.servers:
    result.add(server)

proc getChannelList*(server: ServerState): seq[ChannelState] =
  result = @[]
  for key, ch in server.channels:
    result.add(ch)

# ============================================================
# Send helpers
# ============================================================

const ClientWriteTimeoutMs = 2_000

proc writeClientLine(session: ClientSession, line: string): CpsVoidFuture {.cps.} =
  ## A browser bridge must never be able to backpressure the IRC event
  ## consumer indefinitely. Drop a client whose socket cannot drain promptly;
  ## its next connection can recover every missed message through replay.
  if session.stream.closed: return
  let previous = session.writer
  let done = newCpsVoidFuture()
  session.writer = done
  try:
    if previous != nil: await previous
    if not session.stream.closed:
      let write = session.stream.write(line)
      if write.finished:
        if write.hasError(): session.stream.close()
      else:
        await withTimeout(write, ClientWriteTimeoutMs)
  except CatchableError:
    session.stream.close()
  if session.writer == done: session.writer = nil
  done.complete()

proc sendLine*(session: ClientSession, msg: BouncerMsg): CpsVoidFuture {.cps.} =
  ## Send a bouncer message to a client session as a JSON line.
  let line = msg.toJsonLine() & "\n"
  await writeClientLine(session, line)

proc sendLineRaw*(session: ClientSession, line: string): CpsVoidFuture {.cps.} =
  ## Send a raw string line to a client session.
  await writeClientLine(session, line)

proc broadcastLine*(bouncer: Bouncer, line: string, deliveryKey: string = "",
                    messageId: int64 = 0): CpsVoidFuture {.cps.} =
  # A disconnect can remove a client while a previous write is suspended.
  # Copy only the session references, keeping the recipient set stable.
  let recipients = bouncer.clients
  for i in 0 ..< recipients.len:
    let session = recipients[i]
    await sendLineRaw(session, line)
    if deliveryKey.len > 0 and not session.stream.closed:
      session.lastDeliveredIds[deliveryKey] = messageId

# ============================================================
# Handshake
# ============================================================

proc doHandshake(bouncer: Bouncer, session: ClientSession): CpsFuture[bool] {.cps.} =
  ## Perform the hello handshake. Returns true on success.
  let line = await session.reader.readLine("\n")
  if line.len == 0:
    return false

  try:
    let msg = parseBouncerMsg(line)
    if msg.kind != bmkHello:
      await sendLine(session, BouncerMsg(kind: bmkError,
        errText: "Expected hello message"))
      return false

    session.clientName = msg.helloClientName

    # Verify password if bouncer requires one
    if bouncer.config.password.len > 0:
      if msg.helloPassword != bouncer.config.password:
        await sendLine(session, BouncerMsg(kind: bmkError,
          errText: "Authentication failed"))
        return false

    return true
  except CatchableError:
    return false

# ============================================================
# State sync
# ============================================================

proc networkRules(server: ServerState): seq[string] =
  if server.isupport == nil: return
  for key in ["CASEMAPPING", "CHANTYPES", "PREFIX", "CHANMODES", "STATUSMSG"]:
    if key in server.isupport.raw:
      result.add(key & "=" & server.isupport.raw[key])

proc initialState(bouncer: Bouncer): string =
  ## The client reads exactly one state per server after hello_ok. Build a
  ## single write before yielding so live traffic cannot split that sequence.
  let names = getServerNames(bouncer)
  result = BouncerMsg(kind: bmkHelloOk, helloOkVersion: 1,
    helloOkServers: names).toJsonLine() & "\n"
  for name in names:
    let server = bouncer.servers[name]
    result.add BouncerMsg(kind: bmkServerState,
      ssServer: server.name, ssConnected: server.connected,
      ssNick: server.currentNick, ssRules: networkRules(server),
      ssEchoMessage: server.connected and capEchoMessage in server.enabledCaps,
      ssMultiline: server.multiline,
      ssChannels: getChannelList(server)).toJsonLine()
    result.add '\n'

# ============================================================
# Message replay
# ============================================================

proc replayMessages(bouncer: Bouncer, session: ClientSession,
                    serverName, channel: string,
                    sinceId: int64, limit: int): CpsVoidFuture =
  ## Negative cursors request the newest window. Forward pagination must
  ## advance only through rows actually sent, even when other IDs exist.
  let target = if serverName in bouncer.servers:
                 bouncer.servers[serverName].trackedChannelKey(channel)
               else: channel
  let key = bufferKey(serverName, target)
  var payload = ""
  var cursor = 0'i64
  var more = false
  if key in bouncer.buffers:
    let rb = bouncer.buffers[key]
    let messages = if sinceId < 0: rb.getRecentMessages(limit)
                   else: rb.getMessagesSince(sinceId, limit)
    for message in messages:
      payload.add BouncerMsg(kind: bmkMessage, msgServer: serverName,
        msgData: message, msgReplay: true).toJsonLine()
      payload.add '\n'
    cursor = if messages.len > 0: messages[^1].id
             else: min(max(0'i64, sinceId), rb.newestId())
    more = sinceId >= 0 and limit > 0 and cursor < rb.newestId()
  payload.add BouncerMsg(kind: bmkReplayEnd, reServer: serverName,
    reChannel: channel, reNewestId: cursor, reHasMore: more).toJsonLine()
  payload.add '\n'
  # Reserve one turn of this session's writer for the complete replay page.
  writeClientLine(session, payload)

# ============================================================
# BouncerServ command execution
# ============================================================

## NOTE: addServer/removeServer/reconnectServer/saveConfig are called via
## bouncer.onAddServer/onRemoveServer/onReconnectServer/onSaveConfig callbacks
## set by daemon.nim during initialization. This avoids circular imports.

proc sendBouncerServNotice(session: ClientSession, network, text: string): CpsVoidFuture {.cps.} =
  ## Send a NOTICE from BouncerServ to the client.
  let msg = BufferedMessage(
    id: 0,
    timestamp: 0.0,
    kind: "notice",
    source: "BouncerServ",
    target: session.clientName,
    text: text,
  )
  await sendLine(session, BouncerMsg(kind: bmkMessage,
    msgServer: network,
    msgData: msg))

proc handleBouncerServCmd(bouncer: Bouncer, session: ClientSession,
                           network: string, cmd: BouncerServCmd): CpsVoidFuture {.cps.} =
  ## Execute a BouncerServ command and send responses as NOTICEs.
  case cmd.command
  of "help":
    let topic = if cmd.args.len > 0: cmd.args[0]
                elif cmd.subcommand.len > 0: cmd.subcommand
                else: ""
    let lines = helpLines(topic)
    let lineCount = lines.len
    for hlp in 0 ..< lineCount:
      await sendBouncerServNotice(session, network, lines[hlp])

  of "network":
    case cmd.subcommand
    of "create":
      let sc = parseServerConfigFromFlags(cmd)
      if sc.name.len == 0:
        await sendBouncerServNotice(session, network, "Error: -name is required")
      elif sc.host.len == 0:
        await sendBouncerServNotice(session, network, "Error: -host is required")
      else:
        # Check for duplicate
        let names = getServerNames(bouncer)
        var duplicate = false
        let nameCount = names.len
        for nci in 0 ..< nameCount:
          if names[nci].toLowerAscii() == sc.name.toLowerAscii():
            duplicate = true
            break
        if duplicate:
          await sendBouncerServNotice(session, network, "Error: network '" & sc.name & "' already exists")
        else:
          await bouncer.onAddServer(bouncer, sc)
          bouncer.onSaveConfig(bouncer)
          await sendBouncerServNotice(session, network, "Network '" & sc.name & "' created and connecting...")

    of "delete":
      let name = if cmd.args.len > 0: cmd.args[0] else: ""
      if name.len == 0:
        await sendBouncerServNotice(session, network, "Error: network name is required")
      elif name notin bouncer.servers:
        await sendBouncerServNotice(session, network, "Error: network '" & name & "' not found")
      else:
        await bouncer.onRemoveServer(bouncer, name)
        bouncer.onSaveConfig(bouncer)
        await sendBouncerServNotice(session, network, "Network '" & name & "' removed.")

    of "update":
      let name = if cmd.args.len > 0: cmd.args[0] else: ""
      if name.len == 0:
        await sendBouncerServNotice(session, network, "Error: network name is required")
      else:
        var configIdx = -1
        let serverCount = bouncer.config.servers.len
        for sci in 0 ..< serverCount:
          if bouncer.config.servers[sci].name == name:
            configIdx = sci
            break
        if configIdx < 0:
          await sendBouncerServNotice(session, network, "Error: network '" & name & "' not found")
        else:
          var needsReconnect = false
          if "host" in cmd.flags:
            bouncer.config.servers[configIdx].host = cmd.flags["host"]
            needsReconnect = true
          if "port" in cmd.flags:
            bouncer.config.servers[configIdx].port = parseInt(cmd.flags["port"])
            needsReconnect = true
          if "nick" in cmd.flags:
            bouncer.config.servers[configIdx].nick = cmd.flags["nick"]
            needsReconnect = true
          if "username" in cmd.flags:
            bouncer.config.servers[configIdx].username = cmd.flags["username"]
            needsReconnect = true
          if "realname" in cmd.flags:
            bouncer.config.servers[configIdx].realname = cmd.flags["realname"]
          if "password" in cmd.flags:
            bouncer.config.servers[configIdx].password = cmd.flags["password"]
            needsReconnect = true
          if "tls" in cmd.flags:
            bouncer.config.servers[configIdx].useTls = true
            needsReconnect = true
          let saslPlain = cmd.flags.getOrDefault("sasl-plain", "")
          if saslPlain.len > 0 and ':' in saslPlain:
            let parts = saslPlain.split(":", 1)
            bouncer.config.servers[configIdx].saslUsername = parts[0]
            bouncer.config.servers[configIdx].saslPassword = parts[1]
            needsReconnect = true
          if "join" in cmd.flags:
            let joinStr = cmd.flags["join"]
            var chans: seq[string] = @[]
            let chanParts = joinStr.split(",")
            let chanPartCount = chanParts.len
            for cpi in 0 ..< chanPartCount:
              let chanItem = chanParts[cpi].strip()
              if chanItem.len > 0:
                chans.add(chanItem)
            bouncer.config.servers[configIdx].autoJoinChannels = chans
            if name in bouncer.servers:
              bouncer.servers[name].client.config.autoJoinChannels = chans
          bouncer.onSaveConfig(bouncer)
          if needsReconnect and name in bouncer.servers:
            await sendBouncerServNotice(session, network, "Network '" & name & "' updated. Reconnecting...")
            await bouncer.onReconnectServer(bouncer, name)
          else:
            await sendBouncerServNotice(session, network, "Network '" & name & "' updated.")

    of "status", "":
      let servers = getServerList(bouncer)
      if servers.len == 0:
        await sendBouncerServNotice(session, network, "No networks configured.")
      else:
        let serverCount = servers.len
        for sti in 0 ..< serverCount:
          let s = servers[sti]
          let status = if s.connected: "connected" else: "disconnected"
          let chanCount = s.channels.len
          await sendBouncerServNotice(session, network, s.name & ": " & status &
            " (" & $chanCount & " channels, nick: " & s.currentNick & ")")

    of "connect":
      let name = if cmd.args.len > 0: cmd.args[0] else: ""
      if name.len == 0:
        await sendBouncerServNotice(session, network, "Error: network name is required")
      elif name notin bouncer.servers:
        await sendBouncerServNotice(session, network, "Error: network '" & name & "' not found")
      else:
        await bouncer.onReconnectServer(bouncer, name)
        await sendBouncerServNotice(session, network, "Reconnecting to '" & name & "'...")

    of "disconnect":
      let name = if cmd.args.len > 0: cmd.args[0] else: ""
      if name.len == 0:
        await sendBouncerServNotice(session, network, "Error: network name is required")
      elif name notin bouncer.servers:
        await sendBouncerServNotice(session, network, "Error: network '" & name & "' not found")
      else:
        let server = bouncer.servers[name]
        server.client.config.quitMessage = "Disconnected via BouncerServ"
        await server.client.disconnect()
        await sendBouncerServNotice(session, network, "Disconnected from '" & name & "'.")

    else:
      await sendBouncerServNotice(session, network, "Unknown network subcommand: " & cmd.subcommand)

  of "channel":
    case cmd.subcommand
    of "status", "":
      let filterServer = if cmd.args.len > 0: cmd.args[0] else: ""
      let filterChannel = if cmd.args.len > 1: cmd.args[1] else: ""
      let servers = getServerList(bouncer)
      var anyOutput = false
      let serverCount = servers.len
      for si in 0 ..< serverCount:
        let s = servers[si]
        if filterServer.len > 0 and s.name.toLowerAscii() != filterServer.toLowerAscii():
          continue
        let channels = getChannelList(s)
        let chanCount = channels.len
        for ci in 0 ..< chanCount:
          let ch = channels[ci]
          if filterChannel.len > 0 and not sameIrcName(ch.name, filterChannel, s.isupport.caseMappingOf):
            continue
          let detachStr = if ch.detachState == cdsDetached: " [detached]" else: ""
          await sendBouncerServNotice(session, network, s.name & " " & ch.name &
            ": " & $ch.users.len & " users" & detachStr)
          anyOutput = true
      if not anyOutput:
        await sendBouncerServNotice(session, network, "No channels found.")

    of "update":
      if cmd.args.len < 2:
        await sendBouncerServNotice(session, network, "Usage: channel update <network> <channel> [flags]")
      else:
        let serverName = cmd.args[0]
        let channelName = cmd.args[1]
        if serverName notin bouncer.servers:
          await sendBouncerServNotice(session, network, "Error: network '" & serverName & "' not found")
        else:
          let server = bouncer.servers[serverName]
          let key = server.trackedChannelKey(channelName)
          if key notin server.channels:
            await sendBouncerServNotice(session, network, "Error: channel '" & channelName & "' not found on " & serverName)
          else:
            if "detached" in cmd.flags:
              server.channels[key].detachState = cdsDetached
              let detachMsg = BouncerMsg(kind: bmkChannelDetach,
                cdServer: serverName, cdChannel: channelName)
              let detachLine = detachMsg.toJsonLine() & "\n"
              await broadcastLine(bouncer, detachLine)
              await sendBouncerServNotice(session, network, "Channel " & channelName & " on " & serverName & " detached.")
            elif "attached" in cmd.flags:
              server.channels[key].detachState = cdsAttached
              let attachMsg = BouncerMsg(kind: bmkChannelAttach,
                caServer: serverName, caChannel: channelName)
              let attachLine = attachMsg.toJsonLine() & "\n"
              await broadcastLine(bouncer, attachLine)
              await sendBouncerServNotice(session, network, "Channel " & channelName & " on " & serverName & " reattached.")
            if "relay" in cmd.flags:
              server.channels[key].detachPolicy.relayDetached = cmd.flags["relay"]
            if "reattach-on" in cmd.flags:
              server.channels[key].detachPolicy.reattachOn = cmd.flags["reattach-on"]
            if "detach-after" in cmd.flags:
              server.channels[key].detachPolicy.detachAfter = parseInt(cmd.flags["detach-after"])
            if "detach-on" in cmd.flags:
              server.channels[key].detachPolicy.detachOn = cmd.flags["detach-on"]

    of "delete":
      if cmd.args.len < 2:
        await sendBouncerServNotice(session, network, "Usage: channel delete <network> <channel>")
      else:
        let serverName = cmd.args[0]
        let channelName = cmd.args[1]
        if serverName notin bouncer.servers:
          await sendBouncerServNotice(session, network, "Error: network '" & serverName & "' not found")
        else:
          let server = bouncer.servers[serverName]
          if server.connected:
            await server.client.partChannel(channelName, "Removed via BouncerServ")
          let key = server.trackedChannelKey(channelName)
          server.removeChannel(key)
          let bkey = bufferKey(serverName, key)
          bouncer.buffers.del(bkey)
          await sendBouncerServNotice(session, network, "Channel " & channelName & " removed from " & serverName & ".")

    else:
      await sendBouncerServNotice(session, network, "Unknown channel subcommand: " & cmd.subcommand)

  of "search":
    # "search CPS" parses "CPS" as subcommand; prepend it to args for the text
    var searchParts: seq[string] = @[]
    if cmd.subcommand.len > 0:
      searchParts.add(cmd.subcommand)
    let sArgCount = cmd.args.len
    for sai in 0 ..< sArgCount:
      searchParts.add(cmd.args[sai])
    let text = searchParts.join(" ")
    if text.len == 0:
      await sendBouncerServNotice(session, network, "Usage: search [-in <channel>] [-from <nick>] [-server <name>] [-limit <n>] <text>")
    else:
      let query = SearchQuery(
        text: text,
        nick: cmd.flags.getOrDefault("from", ""),
        channel: cmd.flags.getOrDefault("in", ""),
        serverName: cmd.flags.getOrDefault("server", ""),
        limit: parseInt(cmd.flags.getOrDefault("limit", "50")),
      )
      let searchResult = searchBuffers(bouncer, query)
      if searchResult.messages.len == 0:
        await sendBouncerServNotice(session, network, "No results found.")
      else:
        let msgCount = searchResult.messages.len
        await sendBouncerServNotice(session, network, "Found " & $msgCount & " result(s):" &
          (if searchResult.hasMore: " (more available)" else: ""))
        for sri in 0 ..< msgCount:
          let m = searchResult.messages[sri]
          await sendBouncerServNotice(session, network, "[" & m.source & " -> " & m.target & "] " & m.text)

  else:
    await sendBouncerServNotice(session, network, "Unknown command: " & cmd.command & ". Try 'help'.")

# ============================================================
# Command dispatch
# ============================================================

proc handleClientCommand(bouncer: Bouncer, session: ClientSession,
                         msg: BouncerMsg): CpsVoidFuture {.cps.} =
  ## Handle a command from a bouncer client.
  let route = msg.upstreamRoute()
  if route.command.len > 0 and
      (route.server notin bouncer.servers or not bouncer.servers[route.server].connected):
    await sendLine(session, BouncerMsg(kind: bmkError, errCommand: route.command,
      errServer: route.server, errTarget: route.target, errText: "Network is offline"))
    return
  case msg.kind
  of bmkReplay:
    await replayMessages(bouncer, session,
      msg.replayServer, msg.replayChannel,
      msg.replaySinceId, msg.replayLimit)

  of bmkSendPrivmsg:
    if msg.spTarget.toLowerAscii() == "bouncerserv":
      let cmd = parseBouncerServCmd(msg.spText)
      await handleBouncerServCmd(bouncer, session, msg.spServer, cmd)
    elif msg.spServer in bouncer.servers:
      let server = bouncer.servers[msg.spServer]
      if server.connected:
        await server.client.sendMultiline(msg.spTarget, msg.spText)

  of bmkSendNotice:
    if msg.snServer in bouncer.servers:
      let server = bouncer.servers[msg.snServer]
      if server.connected:
        await server.client.notice(msg.snTarget, msg.snText)

  of bmkJoin:
    if msg.joinServer in bouncer.servers:
      let server = bouncer.servers[msg.joinServer]
      if server.connected:
        await server.client.joinChannel(msg.joinChannel)

  of bmkPart:
    if msg.partServer in bouncer.servers:
      let server = bouncer.servers[msg.partServer]
      if server.connected:
        await server.client.partChannel(msg.partChannel, msg.partReason)

  of bmkNick:
    if msg.nickServer in bouncer.servers:
      let server = bouncer.servers[msg.nickServer]
      if server.connected:
        await server.client.changeNick(msg.nickNewNick)

  of bmkRaw:
    if msg.rawServer in bouncer.servers:
      let server = bouncer.servers[msg.rawServer]
      if server.connected:
        await server.client.sendMessage(msg.rawLine)

  of bmkMarkRead:
    let key = bufferKey(msg.mrServer, msg.mrChannel)
    session.lastSeenIds[key] = msg.mrLastId

  of bmkQuit:
    if msg.quitServer in bouncer.servers:
      let server = bouncer.servers[msg.quitServer]
      if msg.quitReason.len > 0: server.client.config.quitMessage = msg.quitReason
      await server.client.disconnect()

  of bmkAway:
    if msg.awayServer in bouncer.servers:
      let server = bouncer.servers[msg.awayServer]
      if server.connected:
        await server.client.sendMessage("AWAY", msg.awayMessage)

  of bmkBack:
    if msg.backServer in bouncer.servers:
      let server = bouncer.servers[msg.backServer]
      if server.connected:
        await server.client.sendMessage("AWAY")

  of bmkSearch:
    let query = SearchQuery(
      text: msg.searchText,
      nick: msg.searchNick,
      channel: msg.searchChannel,
      serverName: msg.searchServer,
      limit: msg.searchLimit,
      before: msg.searchBefore,
      after: msg.searchAfter,
    )
    let searchResult = searchBuffers(bouncer, query)
    await sendLine(session, BouncerMsg(kind: bmkSearchResults,
      srchServer: msg.searchServer,
      srchMessages: searchResult.messages,
      srchHasMore: searchResult.hasMore))

  else:
    await sendLine(session, BouncerMsg(kind: bmkError,
      errText: "Unexpected message type from client"))

# ============================================================
# Client connection handler
# ============================================================

proc dispatchClientLine(bouncer: Bouncer, session: ClientSession,
                        line: string): CpsVoidFuture {.cps.} =
  # A failed upstream command belongs to one request. Keep the attached
  # client alive and distinguish a rejected command from malformed input.
  var msg: BouncerMsg
  try:
    msg = parseBouncerMsg(line)
  except CatchableError:
    await sendLine(session, BouncerMsg(kind: bmkError, errText: "Invalid JSON"))
    return
  try:
    await handleClientCommand(bouncer, session, msg)
  except CatchableError:
    let route = msg.upstreamRoute()
    await sendLine(session, BouncerMsg(kind: bmkError, errCommand: route.command,
      errServer: route.server, errTarget: route.target, errText: "Command failed"))

proc handleClientConnection*(bouncer: Bouncer,
                              stream: UnixStream): CpsVoidFuture {.cps.} =
  ## Handle a single bouncer client connection.
  let session = ClientSession(
    id: bouncer.nextClientId,
    stream: stream,
    reader: newBufferedReader(stream.AsyncStream),
    lastSeenIds: initTable[string, int64](),
    lastDeliveredIds: initTable[string, int64](),
  )
  bouncer.nextClientId += 1
  # Handshake
  let ok = await doHandshake(bouncer, session)
  if not ok:
    stream.close()
    return

  # Load per-client delivery tracking from disk
  if session.clientName.len > 0:
    try:
      session.lastDeliveredIds = loadClientDeliveryIds(bouncer.config.logDir, session.clientName)
    except CatchableError as err:
      stderr.writeLine "Could not load delivery markers: ", err.msg

  # Reserve the first write for the full initial snapshot. Only then can
  # the client take part in broadcasts, including the AWAY response.
  let snapshot = initialState(bouncer)
  bouncer.clients.add(session)
  await writeClientLine(session, snapshot)

  # Auto-away: clear away when first client connects
  if not stream.closed and bouncer.clients.len == 1 and bouncer.config.autoAway:
    let awayServers = getServerList(bouncer)
    let awayCount = awayServers.len
    for ai in 0 ..< awayCount:
      if awayServers[ai].connected:
        try:
          await awayServers[ai].client.sendMessage("AWAY")
        except CatchableError:
          discard

  # Read loop
  var connected = true
  while connected and not stream.closed:
    try:
      let line = await session.reader.readLine("\n", 8 * 1024 * 1024)
      if line.len == 0 and session.reader.atEof:
        connected = false
      elif line.len > 0:
        await dispatchClientLine(bouncer, session, line)
    except CatchableError:
      connected = false

  # Cleanup
  stream.close()
  for i in 0 ..< bouncer.clients.len:
    if bouncer.clients[i].id == session.id:
      bouncer.clients.delete(i)
      break

  # A failed disk write must not leave the session registered.
  if session.clientName.len > 0:
    try:
      saveClientDeliveryIds(bouncer.config.logDir, session.clientName, session.lastDeliveredIds)
    except CatchableError as err:
      stderr.writeLine "Could not save delivery markers: ", err.msg

  # Auto-away: set away when last client disconnects
  if bouncer.clients.len == 0 and bouncer.config.autoAway:
    let awayMsg = if bouncer.config.autoAwayMessage.len > 0:
                    bouncer.config.autoAwayMessage
                  else:
                    "Detached from bouncer"
    let awayServers = getServerList(bouncer)
    let awayCount = awayServers.len
    for ai in 0 ..< awayCount:
      if awayServers[ai].connected:
        try:
          await awayServers[ai].client.sendMessage("AWAY", awayMsg)
        except CatchableError:
          discard

# ============================================================
# Broadcast to all connected clients
# ============================================================

proc isChannelDetached*(bouncer: Bouncer, serverName, target: string): bool =
  ## Check if a channel is detached on this server.
  if serverName in bouncer.servers:
    let server = bouncer.servers[serverName]
    let key = server.trackedChannelKey(target)
    if key in server.channels:
      return server.channels[key].detachState == cdsDetached
  return false

proc checkDetachPolicies*(bouncer: Bouncer, serverName: string,
                           msg: BufferedMessage) =
  ## Check detach policies and auto-reattach/detach as needed.
  ## Non-CPS helper (called from CPS context).
  if serverName notin bouncer.servers:
    return
  let server = bouncer.servers[serverName]
  let key = server.trackedChannelKey(msg.target)
  if key notin server.channels:
    return
  let ch = server.channels[key]
  # Auto-reattach on message
  if ch.detachState == cdsDetached:
    if ch.detachPolicy.reattachOn == "message" and msg.kind in ["privmsg", "notice", "action"]:
      server.channels[key].detachState = cdsAttached
    elif ch.detachPolicy.reattachOn == "highlight" and msg.kind in ["privmsg", "notice", "action"]:
      if server.currentNick.toLowerAscii() in msg.text.toLowerAscii():
        server.channels[key].detachState = cdsAttached

proc broadcastToClients*(bouncer: Bouncer, serverName: string,
                         msg: BufferedMessage): CpsVoidFuture {.cps.} =
  ## Send a message to all connected bouncer clients.
  ## Skips forwarding for detached channels (messages are still buffered).
  # Check detach policies (may auto-reattach)
  checkDetachPolicies(bouncer, serverName, msg)

  # Skip if channel is detached (unless relay policy says otherwise)
  if isChannelDetached(bouncer, serverName, msg.target):
    let server = bouncer.servers[serverName]
    let key = server.trackedChannelKey(msg.target)
    let policy = server.channels[key].detachPolicy
    # Check relay policy
    if policy.relayDetached == "none":
      return
    elif policy.relayDetached == "highlight":
      if server.currentNick.toLowerAscii() notin msg.text.toLowerAscii():
        return
    # "message" → relay all (fall through)

  let bouncerMsg = BouncerMsg(kind: bmkMessage,
    msgServer: serverName,
    msgData: msg)
  let line = bouncerMsg.toJsonLine() & "\n"
  let deliveryKey = bufferKey(serverName, msg.target)
  await broadcastLine(bouncer, line, deliveryKey, msg.id)

proc broadcastChannelUpdate*(bouncer: Bouncer, serverName: string,
                              channel: ChannelState): CpsVoidFuture {.cps.} =
  ## Broadcast a channel state update to all clients.
  let bmsg = BouncerMsg(kind: bmkChannelUpdate,
    cuServer: serverName,
    cuChannel: channel)
  let line = bmsg.toJsonLine() & "\n"
  await broadcastLine(bouncer, line)

proc broadcastServerConnected*(bouncer: Bouncer, serverName, nick: string,
                               echoMessage: bool = false,
                               multiline: MultilineLimits = MultilineLimits()): CpsVoidFuture {.cps.} =
  let bmsg = BouncerMsg(kind: bmkServerConnected,
    scServer: serverName, scNick: nick, scEchoMessage: echoMessage, scMultiline: multiline)
  let line = bmsg.toJsonLine() & "\n"
  await broadcastLine(bouncer, line)

proc broadcastServerDisconnected*(bouncer: Bouncer, serverName, reason: string): CpsVoidFuture {.cps.} =
  let bmsg = BouncerMsg(kind: bmkServerDisconnected,
    sdServer: serverName, sdReason: reason)
  let line = bmsg.toJsonLine() & "\n"
  await broadcastLine(bouncer, line)

proc broadcastNickChanged*(bouncer: Bouncer, serverName, oldNick, newNick: string): CpsVoidFuture {.cps.} =
  let bmsg = BouncerMsg(kind: bmkNickChanged,
    ncServer: serverName, ncOldNick: oldNick, ncNewNick: newNick)
  let line = bmsg.toJsonLine() & "\n"
  await broadcastLine(bouncer, line)

# ============================================================
# Accept loop
# ============================================================

proc startClientServer*(bouncer: Bouncer): CpsVoidFuture {.cps.} =
  ## Start the Unix socket accept loop for bouncer clients.
  bouncer.resetStopSignal()
  bouncer.listener = unixListen(bouncer.config.socketPath)
  while bouncer.running:
    try:
      let client = await bouncer.listener.accept()
      bouncer.clientGroup.spawn(handleClientConnection(bouncer, client))
    except CatchableError:
      if bouncer.running:
        await sleepOrSignal(100, bouncer.stopSignal)  # Brief pause before retrying accept
