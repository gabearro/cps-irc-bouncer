## Test: Bouncer Integration (Unix Socket Handshake)
##
## Starts the bouncer with a dummy config (no real IRC server),
## connects a client via Unix socket, performs the hello handshake,
## verifies server state is received, sends a replay request.

import std/[tempfiles, tables, os]
import cps/runtime
import cps/transform
import cps/eventloop
import cps/io/streams
import cps/io/unix
import cps/io/buffered
import cps/io/timeouts
import cps/bouncer/types
import cps/bouncer/protocol
import cps/bouncer/buffer
import cps/bouncer/state
import cps/bouncer/server
import cps/bouncer/daemon

let
  testDir = createTempDir("cps-bnc-", "")
  testSocketPath = testDir / "test.sock"
  testLogDir = testDir / "logs" & "/"

proc cleanup() =
  discard tryRemoveFile(testSocketPath)
  removeDir(testLogDir)

proc testClient(): CpsVoidFuture {.cps.} =
  ## Connect to the bouncer, do the handshake, check state, then disconnect.
  # Give the bouncer a moment to start listening
  await cpsSleep(200)

  echo "Client: connecting to bouncer..."
  let stream = await unixConnect(testSocketPath)
  let reader = newBufferedReader(stream.AsyncStream)
  echo "Client: connected!"

  # Send hello
  let helloMsg = BouncerMsg(kind: bmkHello, helloVersion: 1, helloClientName: "test-client")
  let helloLine = helloMsg.toJsonLine() & "\n"
  await stream.write(helloLine)
  echo "Client: sent hello"

  # Read hello_ok
  let okLine = await reader.readLine("\n")
  let okMsg = parseBouncerMsg(okLine)
  assert okMsg.kind == bmkHelloOk, "Expected hello_ok, got: " & $okMsg.kind
  assert okMsg.helloOkVersion == 1
  assert okMsg.helloOkServers == @["testnet"]
  echo "Client: got hello_ok, servers: ", okMsg.helloOkServers

  # Read server_state for "testnet"
  let stateLine = await reader.readLine("\n")
  let stateMsg = parseBouncerMsg(stateLine)
  assert stateMsg.kind == bmkServerState, "Expected server_state, got: " & $stateMsg.kind
  assert stateMsg.ssServer == "testnet"
  assert stateMsg.ssNick == "testbot"
  # Server won't be connected (no real IRC), so connected should be false
  echo "Client: got server_state for '", stateMsg.ssServer, "', connected=", stateMsg.ssConnected,
       ", nick=", stateMsg.ssNick

  # Send replay request (will get replay_end with newestId=0 since no messages)
  let replayMsg = BouncerMsg(kind: bmkReplay,
    replayServer: "testnet", replayChannel: "#test",
    replaySinceId: 0, replayLimit: 100)
  await stream.write(replayMsg.toJsonLine() & "\n")
  echo "Client: sent replay request"

  let replayEndLine = await reader.readLine("\n")
  let replayEnd = parseBouncerMsg(replayEndLine)
  assert replayEnd.kind == bmkReplayEnd, "Expected replay_end, got: " & $replayEnd.kind
  assert replayEnd.reServer == "testnet"
  assert replayEnd.reChannel == "#test"
  echo "Client: got replay_end, newestId=", replayEnd.reNewestId

  # Close
  stream.close()
  echo "Client: disconnected"
  echo ""
  echo "PASS: bouncer integration test (handshake + state + replay)"

proc runTest(): CpsVoidFuture {.cps.} =
  ## Run the bouncer and the test client concurrently.
  cleanup()

  # Create config
  let config = BouncerConfig(
    socketPath: testSocketPath,
    logDir: testLogDir,
    bufferSize: 100,
    flushIntervalMs: 60000,
    servers: @[BouncerServerConfig(
      name: "testnet",
      host: "127.0.0.1",
      port: 16667,  # No server listening here
      nick: "testbot",
      username: "cps",
      realname: "Test",
      useTls: false,
      autoJoinChannels: @["#test"],
    )],
  )

  let bouncer = newBouncer(config)

  # Ensure dirs
  if not dirExists(testLogDir):
    createDir(testLogDir)
  let socketDir = parentDir(testSocketPath)
  if not dirExists(socketDir):
    createDir(socketDir)

  # Initialize servers (won't connect since no real IRC server)
  initServersFromConfig(bouncer, config)

  echo "Starting bouncer client server..."
  # Start accept loop in background
  let serverFut = startClientServer(bouncer)

  # Run test client
  await testClient()

  # Shutdown
  bouncer.running = false
  bouncer.signalStop()
  if bouncer.listener != nil:
    bouncer.listener.close()
  serverFut.cancel()

  cleanup()

proc runStopWakeRegression(): CpsVoidFuture {.cps.} =
  ## Regression: stop signal should wake accept/periodic loops promptly.
  cleanup()
  let config = BouncerConfig(
    socketPath: testSocketPath,
    logDir: testLogDir,
    bufferSize: 64,
    flushIntervalMs: 120000,
    servers: @[],
  )
  let bouncer = newBouncer(config)

  if not dirExists(testLogDir):
    createDir(testLogDir)
  let socketDir = parentDir(testSocketPath)
  if not dirExists(socketDir):
    createDir(socketDir)

  let serverFut = startClientServer(bouncer)
  let flushFut = periodicFlush(bouncer)
  let detachFut = checkDetachTimers(bouncer)

  await cpsSleep(120)
  bouncer.running = false
  bouncer.signalStop()
  if bouncer.listener != nil:
    bouncer.listener.close()

  await withTimeout(serverFut, 1000)
  await withTimeout(flushFut, 1000)
  await withTimeout(detachFut, 1000)
  cleanup()

block testRestart:
  let config = BouncerConfig(socketPath: testSocketPath, logDir: testLogDir,
    bufferSize: 10, servers: @[BouncerServerConfig(name: "testnet",
    host: "127.0.0.1", port: 1, nick: "testbot")])
  let console = newMessageRingBuffer(10)
  console.push(BufferedMessage(id: 112, kind: "system", text: "online"))
  console.flushToDisk(testLogDir, "testnet", "")
  let first = newBouncer(config)
  initServersFromConfig(first, config)
  doAssert first.servers["testnet"].nextMsgId == 112
  let privateChat = newMessageRingBuffer(10)
  privateChat.push(BufferedMessage(id: 141, kind: "privmsg", target: "testbot", text: "hello"))
  first.buffers[bufferKey("testnet", "testbot")] = privateChat
  first.flushAll()
  let restored = newBouncer(config)
  initServersFromConfig(restored, config)
  let connected = processEvent(restored.servers["testnet"], IrcEvent(kind: iekConnected))
  doAssert connected[0].id == 142
  echo "PASS: server and private message cursors survive restart without autojoin"
  cleanup()

block:
  let fut = withTimeout(runTest(), 5000)
  runCps(fut)
  if fut.hasError(): raise fut.getError()

block:
  let fut = withTimeout(runStopWakeRegression(), 5000)
  runCps(fut)
  if fut.hasError(): raise fut.getError()
  echo "PASS: bouncer stop wake regression"

echo "\nBouncer integration test complete!"

removeDir(testDir)
