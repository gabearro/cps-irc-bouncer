## Test: Bouncer State Tracking
##
## Tests IrcEvent processing for channel/user/topic state management.

import std/[tables, strutils, options]
import cps/bouncer/bridge
import cps/irc/protocol
import cps/bouncer/types
import cps/bouncer/state

# ============================================================
# Helpers
# ============================================================

proc newTestServer(name: string = "test", nick: string = "me"): ServerState =
  ServerState(
    name: name,
    channels: initTable[string, ChannelState](),
    currentNick: nick,
    enabledCaps: @[],
    isupport: newISupport(),
    lagMs: -1,
    connected: false,
    nextMsgId: 0,
  )

# ============================================================
# Connection events
# ============================================================

block testConnected:
  var server = newTestServer()
  let msgs = processEvent(server, IrcEvent(kind: iekConnected))
  assert server.connected == true
  assert msgs.len == 1
  assert msgs[0].kind == "system"
  assert "Connected" in msgs[0].text
  echo "PASS: iekConnected updates state"

block testDisconnected:
  var server = newTestServer()
  server.connected = true
  server.channels["#test"] = ChannelState(
    name: "#test",
    users: {"user1": "", "user2": "@"}.toTable,
  )
  let msgs = processEvent(server, IrcEvent(kind: iekDisconnected, reason: "timeout"))
  assert server.connected == false
  assert server.channels["#test"].users.len == 0  # Users cleared
  assert msgs.len == 1
  assert msgs[0].kind == "system"
  echo "PASS: iekDisconnected clears users"

# ============================================================
# Channel join/part/kick
# ============================================================

block testSelfJoin:
  var server = newTestServer()
  let evt = IrcEvent(kind: iekJoin, joinNick: "me", joinChannel: "#nim",
    joinPrefix: IrcPrefix(raw: "me!user@host"))
  let msgs = processEvent(server, evt)
  assert "#nim" in server.channels
  assert "me" in server.channels["#nim"].users
  assert msgs.len == 1
  assert msgs[0].kind == "join"
  echo "PASS: self join creates channel"

block testOtherJoin:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(
    name: "#nim", users: {"me": ""}.toTable)
  let evt = IrcEvent(kind: iekJoin, joinNick: "other", joinChannel: "#nim",
    joinPrefix: IrcPrefix(raw: "other!u@h"))
  let msgs = processEvent(server, evt)
  assert "other" in server.channels["#nim"].users
  assert msgs.len == 1
  echo "PASS: other join adds user"

block testSelfPart:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(
    name: "#nim", users: {"me": "", "other": ""}.toTable)
  let evt = IrcEvent(kind: iekPart, partNick: "me", partChannel: "#nim",
    partReason: "bye", partPrefix: IrcPrefix())
  let msgs = processEvent(server, evt)
  assert "#nim" notin server.channels  # Channel removed
  assert msgs.len == 1
  assert msgs[0].kind == "part"
  echo "PASS: self part removes channel"

block testOtherPart:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(
    name: "#nim", users: {"me": "", "other": ""}.toTable)
  let evt = IrcEvent(kind: iekPart, partNick: "other", partChannel: "#nim",
    partReason: "", partPrefix: IrcPrefix())
  let msgs = processEvent(server, evt)
  assert "#nim" in server.channels
  assert "other" notin server.channels["#nim"].users
  assert "me" in server.channels["#nim"].users
  echo "PASS: other part removes user"

block testKickSelf:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(
    name: "#nim", users: {"me": ""}.toTable)
  let evt = IrcEvent(kind: iekKick, kickChannel: "#nim",
    kickNick: "me", kickBy: "op", kickReason: "bye")
  let msgs = processEvent(server, evt)
  assert "#nim" notin server.channels
  assert msgs.len == 1
  assert msgs[0].kind == "kick"
  echo "PASS: self kick removes channel"

block testKickOther:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(
    name: "#nim", users: {"me": "", "other": ""}.toTable)
  let evt = IrcEvent(kind: iekKick, kickChannel: "#nim",
    kickNick: "other", kickBy: "me", kickReason: "reason")
  let msgs = processEvent(server, evt)
  assert "other" notin server.channels["#nim"].users
  echo "PASS: kick other removes user"

# ============================================================
# Quit / Nick
# ============================================================

block testQuit:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(
    name: "#nim", users: {"me": "", "quitter": ""}.toTable)
  server.channels["#other"] = ChannelState(
    name: "#other", users: {"quitter": "@", "someone": ""}.toTable)
  let evt = IrcEvent(kind: iekQuit, quitNick: "quitter",
    quitReason: "bye", quitPrefix: IrcPrefix())
  let msgs = processEvent(server, evt)
  assert "quitter" notin server.channels["#nim"].users
  assert "quitter" notin server.channels["#other"].users
  assert msgs.len == 1
  echo "PASS: quit removes user from all channels"

block testNickChangeSelf:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(
    name: "#nim", users: {"me": "@"}.toTable)
  let evt = IrcEvent(kind: iekNick, nickOld: "me", nickNew: "me_")
  let msgs = processEvent(server, evt)
  assert server.currentNick == "me_"
  assert "me" notin server.channels["#nim"].users
  assert "me_" in server.channels["#nim"].users
  assert server.channels["#nim"].users["me_"] == "@"  # Prefix preserved
  assert msgs.len == 1
  echo "PASS: self nick change updates currentNick and channels"

block testNickChangeOther:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(
    name: "#nim", users: {"me": "", "old": "+"}.toTable)
  let evt = IrcEvent(kind: iekNick, nickOld: "old", nickNew: "new")
  let msgs = processEvent(server, evt)
  assert server.currentNick == "me"  # Unchanged
  assert "old" notin server.channels["#nim"].users
  assert "new" in server.channels["#nim"].users
  assert server.channels["#nim"].users["new"] == "+"
  echo "PASS: other nick change renames in channels"

# ============================================================
# Topic / Mode
# ============================================================

block testTopic:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(name: "#nim",
    users: initTable[string, string]())
  let evt = IrcEvent(kind: iekTopic, topicChannel: "#nim",
    topicText: "New topic!", topicBy: "admin")
  let msgs = processEvent(server, evt)
  assert server.channels["#nim"].topic == "New topic!"
  assert server.channels["#nim"].topicSetBy == "admin"
  assert msgs.len == 1
  assert msgs[0].kind == "topic"
  echo "PASS: topic updates channel state"

block testModeUserOp:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(name: "#nim",
    users: {"user1": ""}.toTable)
  let evt = IrcEvent(kind: iekMode, modeTarget: "#nim",
    modeChanges: "+o", modeParams: @["user1"])
  let msgs = processEvent(server, evt)
  assert server.channels["#nim"].users["user1"] == "@"
  assert msgs.len == 1
  echo "PASS: +o sets @ prefix"

block testModeUserDeop:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(name: "#nim",
    users: {"user1": "@"}.toTable)
  let evt = IrcEvent(kind: iekMode, modeTarget: "#nim",
    modeChanges: "-o", modeParams: @["user1"])
  let msgs = processEvent(server, evt)
  assert server.channels["#nim"].users["user1"] == ""
  echo "PASS: -o clears prefix"

block testModeVoice:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(name: "#nim",
    users: {"user1": ""}.toTable)
  let evt = IrcEvent(kind: iekMode, modeTarget: "#nim",
    modeChanges: "+v", modeParams: @["user1"])
  let msgs = processEvent(server, evt)
  assert server.channels["#nim"].users["user1"] == "+"
  echo "PASS: +v sets + prefix"

# ============================================================
# NAMES reply (numeric 353)
# ============================================================

block testNamesReply:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(name: "#nim",
    users: initTable[string, string]())
  let evt = IrcEvent(kind: iekNumeric, numCode: 353,
    numParams: @["me", "=", "#nim", "@op +voice regular"])
  let msgs = processEvent(server, evt)
  assert server.channels["#nim"].users.len == 3
  assert server.channels["#nim"].users["op"] == "@"
  assert server.channels["#nim"].users["voice"] == "+"
  assert server.channels["#nim"].users["regular"] == ""
  assert msgs.len == 0  # NAMES reply is not buffered
  echo "PASS: NAMES reply populates users"

block testTopicNumeric:
  var server = newTestServer()
  server.channels["#nim"] = ChannelState(name: "#nim",
    users: initTable[string, string]())
  let evt = IrcEvent(kind: iekNumeric, numCode: 332,
    numParams: @["me", "#nim", "The topic text"])
  let msgs = processEvent(server, evt)
  assert server.channels["#nim"].topic == "The topic text"
  assert msgs.len == 0  # 332 is not buffered
  echo "PASS: 332 RPL_TOPIC sets topic"

# ============================================================
# Messages
# ============================================================

block testPrivmsg:
  var server = newTestServer()
  let evt = IrcEvent(kind: iekPrivMsg, pmSource: "nick",
    pmTarget: "#nim", pmText: "hello", pmPrefix: IrcPrefix(raw: "nick!u@h"))
  let msgs = processEvent(server, evt)
  assert msgs.len == 1
  assert msgs[0].kind == "privmsg"
  assert msgs[0].source == "nick"
  assert msgs[0].target == "#nim"
  assert msgs[0].text == "hello"
  assert msgs[0].id > 0
  echo "PASS: privmsg creates buffered message"

block testNotice:
  var server = newTestServer()
  let evt = IrcEvent(kind: iekNotice, pmSource: "server",
    pmTarget: "me", pmText: "notice text", pmPrefix: IrcPrefix())
  let msgs = processEvent(server, evt)
  assert msgs.len == 1
  assert msgs[0].kind == "notice"
  echo "PASS: notice creates buffered message"

block testCtcpAction:
  var server = newTestServer()
  let evt = IrcEvent(kind: iekCtcp, ctcpSource: "nick",
    ctcpTarget: "#nim", ctcpCommand: "ACTION", ctcpArgs: "waves",
    ctcpPrefix: IrcPrefix(raw: "nick!u@h"))
  let msgs = processEvent(server, evt)
  assert msgs.len == 1
  assert msgs[0].kind == "action"
  assert msgs[0].text == "waves"
  echo "PASS: CTCP ACTION creates action message"

block testCtcpOther:
  var server = newTestServer()
  let evt = IrcEvent(kind: iekCtcp, ctcpSource: "nick",
    ctcpTarget: "me", ctcpCommand: "VERSION", ctcpArgs: "",
    ctcpPrefix: IrcPrefix())
  let msgs = processEvent(server, evt)
  assert msgs.len == 1
  assert msgs[0].kind == "ctcp"
  assert msgs[0].source == "nick"
  assert msgs[0].target == "me"
  assert msgs[0].text == "VERSION"
  echo "PASS: non-ACTION CTCP creates buffered message"

# ============================================================
# Away
# ============================================================

block testAwaySelf:
  var server = newTestServer()
  let evt = IrcEvent(kind: iekAway, awayNick: "me",
    awayMessage: "gone", awayPrefix: IrcPrefix())
  discard processEvent(server, evt)
  assert server.isAway == true
  echo "PASS: self away sets isAway"

block testBackSelf:
  var server = newTestServer()
  server.isAway = true
  let evt = IrcEvent(kind: iekAway, awayNick: "me",
    awayMessage: "", awayPrefix: IrcPrefix())
  discard processEvent(server, evt)
  assert server.isAway == false
  echo "PASS: self back clears isAway"

# ============================================================
# Case-insensitive channel names
# ============================================================

block testCaseInsensitive:
  var server = newTestServer()
  let joinEvt = IrcEvent(kind: iekJoin, joinNick: "me", joinChannel: "#NIM",
    joinPrefix: IrcPrefix())
  discard processEvent(server, joinEvt)
  assert "#nim" in server.channels  # Stored lowercase
  let topicEvt = IrcEvent(kind: iekTopic, topicChannel: "#Nim",
    topicText: "test", topicBy: "op")
  discard processEvent(server, topicEvt)
  assert server.channels["#nim"].topic == "test"  # Found via lowercase
  echo "PASS: case-insensitive channel tracking"

# ============================================================
# Message ID monotonicity
# ============================================================

block testIdMonotonic:
  var server = newTestServer()
  var ids: seq[int64] = @[]
  for i in 0 ..< 5:
    let evt = IrcEvent(kind: iekPrivMsg, pmSource: "nick",
      pmTarget: "#ch", pmText: "msg" & $i, pmPrefix: IrcPrefix())
    let msgs = processEvent(server, evt)
    ids.add(msgs[0].id)
  for i in 1 ..< ids.len:
    assert ids[i] > ids[i-1]
  echo "PASS: message IDs are monotonically increasing"

block testNetworkNickAndRosterRefresh:
  let server = newTestServer()
  server.client = newIrcClient("127.0.0.1", 1, "me_")
  server.client.enabledCaps = @[capEchoMessage]
  discard processEvent(server, IrcEvent(kind: iekConnected))
  doAssert server.currentNick == "me_" and capEchoMessage in server.enabledCaps
  discard processEvent(server, IrcEvent(kind: iekJoin, joinNick: "ME_", joinChannel: "#Room"))
  discard processEvent(server, IrcEvent(kind: iekJoin, joinNick: "old", joinChannel: "#room"))
  discard processEvent(server, IrcEvent(kind: iekNumeric, numCode: 353,
    numParams: @["me_", "=", "#room", "@+Alice!a@host me_!m@host"]))
  discard processEvent(server, IrcEvent(kind: iekJoin, joinNick: "late", joinChannel: "#room"))
  discard processEvent(server, IrcEvent(kind: iekNumeric, numCode: 353,
    numParams: @["me_", "=", "#room", "+Bob!b@host"]))
  discard processEvent(server, IrcEvent(kind: iekNumeric, numCode: 366,
    numParams: @["me_", "#room", "End of NAMES"]))
  doAssert server.channels["#room"].users ==
    {"me_": "", "Alice": "@+", "Bob": "+", "late": ""}.toTable
  discard processEvent(server, IrcEvent(kind: iekMode, modeTarget: "#room",
    modeChanges: "+l-o", modeParams: @["10", "ALICE"]))
  doAssert server.channels["#room"].users["Alice"] == "+"
  discard processEvent(server, IrcEvent(kind: iekQuit, quitNick: "bob"))
  doAssert "Bob" notin server.channels["#room"].users
  let snapshot = channelStateToIrcEvents("me_", @[server.channels["#room"]])
  doAssert snapshot[1].numParams[0 .. 2] == @["me_", "=", "#Room"]
  doAssert snapshot[2].numParams[0 .. 1] == @["me_", "#Room"]
  discard processEvent(server, IrcEvent(kind: iekJoin, joinNick: "me_", joinChannel: "#ROOM"))
  doAssert server.client.config.autoJoinChannels == @["#Room"]
  discard processEvent(server, IrcEvent(kind: iekPart, partNick: "Me_", partChannel: "#room"))
  doAssert server.client.config.autoJoinChannels.len == 0
  discard processEvent(server, IrcEvent(kind: iekDisconnected))
  doAssert server.enabledCaps.len == 0 and server.rosters.len == 0
  echo "PASS: accepted nick and split NAMES with masks, mode changes and quits"

block testNativeEvents:
  let server = newTestServer()
  let input = IrcEvent(kind: iekNumeric, numCode: 311, numPrefix: parsePrefix("irc.local"),
    numParams: @["me", "alice", "u", "host", "*", "Alice Example"],
    msgTime: "2026-03-25T01:02:03.456Z")
  let message = parseBouncerMsg(buildBouncerLine(BouncerMsg(kind: bmkMessage,
    msgServer: server.name, msgData: processEvent(server, input)[0]))).msgData
  let output = bouncerMsgToIrcEvent(message, server.name).get()
  doAssert output.numCode == input.numCode and output.numParams == input.numParams
  doAssert output.msgTime == input.msgTime and output.numPrefix.raw == input.numPrefix.raw
  doAssert bouncerMsgToIrcEvent(message, server.name, true).isNone
  let offer = IrcEvent(kind: iekDccSend, dccSource: "Alice", dccInfo: DccInfo(
    kind: "SEND", filename: "example file.mp3", ip: 2130706433, port: 4321,
    filesize: 5000000000'i64, token: "123"))
  let record = parseBouncerMsg(buildBouncerLine(BouncerMsg(kind: bmkMessage,
    msgServer: server.name, msgData: processEvent(server, offer)[0]))).msgData
  let decoded = bouncerMsgToIrcEvent(record, server.name).get()
  doAssert decoded.kind == iekDccSend and decoded.dccInfo == offer.dccInfo
  doAssert bouncerMsgToIrcEvent(record, server.name, true).isNone
  let chat = IrcEvent(kind: iekDccChat, dccSource: "Archive", dccInfo: DccInfo(
    kind: "CHAT", filename: "chat", ip: 2130706433, port: 4321, filesize: -1))
  let invitation = parseBouncerMsg(buildBouncerLine(BouncerMsg(kind: bmkMessage,
    msgServer: server.name, msgData: processEvent(server, chat)[0]))).msgData
  let live = bouncerMsgToIrcEvent(invitation, server.name).get()
  doAssert live.kind == iekDccChat and live.dccInfo == chat.dccInfo and live.dccSource == "Archive"
  doAssert bouncerMsgToIrcEvent(invitation, server.name, true).isNone
  for bad in ["missing", "0\t1234", "4294967296\t1234", "2130706433\t65536"]:
    doAssert bouncerMsgToIrcEvent(BufferedMessage(kind: "dcc-chat", source: "bot", text: bad), server.name).isNone
  for bad in ["missing", "file\t0\t0\t1", "file\t4294967296\t1234\t1"]:
    doAssert bouncerMsgToIrcEvent(BufferedMessage(kind: "dcc", text: bad), server.name).isNone
  echo "PASS: server time, WHOIS and live DCC conversion"

block networkRules:
  let server = newTestServer(nick = "me[1]")
  discard server.processEvent(IrcEvent(kind: iekNumeric, numCode: 5, numParams: @[
    "me[1]", "CASEMAPPING=rfc1459", "PREFIX=(Yov)!@+", "CHANMODES=X,k,l,im",
    "STATUSMSG=@", "are supported"]))
  discard server.processEvent(IrcEvent(kind: iekJoin, joinChannel: "#chat[1]", joinNick: "ME{1}"))
  discard server.processEvent(IrcEvent(kind: iekNumeric, numCode: 353,
    numParams: @["me[1]", "=", "#CHAT{1}", "!+Ada[X]!user@host Bob me[1]"]))
  discard server.processEvent(IrcEvent(kind: iekNumeric, numCode: 366,
    numParams: @["me[1]", "#chat{1}", "done"]))
  let key = server.trackedChannelKey("#CHAT{1}")
  doAssert server.channels[key].users["Ada[X]"] == "!+"
  discard server.processEvent(IrcEvent(kind: iekMode, modeTarget: "#chat{1}",
    modeChanges: "+X-Y+o", modeParams: @["mask", "ada{x}", "bob"]))
  doAssert server.channels[key].users["Ada[X]"] == "+"
  doAssert server.channels[key].users["Bob"] == "@"
  let live = server.processEvent(IrcEvent(kind: iekPrivMsg, pmSource: "Ada[X]",
    pmTarget: "@#chat[1]", pmText: "live"))
  doAssert live.len == 1 and live[0].target == "#chat[1]"
  doAssert server.processEvent(IrcEvent(kind: iekPrivMsg, pmSource: "Ada[X]",
    pmTarget: "#chat[1]", pmText: "old", historyTarget: "#chat[1]")).len == 0
  let msg = BouncerMsg(kind: bmkServerState, ssServer: "local", ssNick: "me[1]",
    ssRules: @["CASEMAPPING=rfc1459", "STATUSMSG=@", "PREFIX=(Yov)!@+"])
  doAssert parseBouncerMsg(msg.toJsonLine()).ssRules == msg.ssRules
  echo "PASS: server rules, status targets and history isolation"

echo "\nAll bouncer state tests passed!"
