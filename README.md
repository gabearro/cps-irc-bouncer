# CPS IRC Bouncer

A persistent IRC bouncer built on `cps-irc`. It keeps upstream IRC
connections alive in a background process, maintains channel state, buffers
messages, and replays history when a client reconnects over a local Unix
socket.

This is the session layer used by the CPS IRC applications. It can also be used
as a library by another client that speaks the bouncer protocol.

## Features

- Multiple upstream IRC networks in one daemon
- Persistent channel/query buffers stored as JSONL
- Unix-socket client protocol with optional authentication
- State replay when a client attaches
- Live forwarding of messages, joins, parts, modes, topics, and user state
- Auto-away when the last client detaches
- Detach/reattach policies and per-channel history
- Runtime server add/remove/reconnect commands
- Graceful signal handling and atomic configuration writes
- Search across buffered history

## Requirements

- Nim 2.0 or newer
- [cps-runtime](https://github.com/gabearro/cps-runtime)
- [cps-irc](https://github.com/gabearro/cps-irc)

## Install

```sh
nimble install https://github.com/gabearro/cps-irc-bouncer@#v1.0.1
```

## Build the daemon

```sh
git clone https://github.com/gabearro/cps-irc-bouncer
cd cps-irc-bouncer
nimble install -d -y
nim c -o:cps-bouncer examples/bouncer/cps_bouncer.nim
```

Run it with a JSON configuration:

```sh
./cps-bouncer ~/.config/cps-bouncer/config.json
```

If the file does not exist, the daemon can create a default configuration
template.

## Configuration

```json
{
  "socketPath": "/Users/me/.config/cps-bouncer/bouncer.sock",
  "logDir": "/Users/me/.config/cps-bouncer/logs/",
  "bufferSize": 10000,
  "flushIntervalMs": 30000,
  "password": "",
  "autoAway": true,
  "autoAwayMessage": "Detached from bouncer",
  "servers": [
    {
      "name": "libera",
      "host": "irc.libera.chat",
      "port": 6697,
      "nick": "mynick",
      "username": "cps",
      "realname": "CPS IRC Bouncer",
      "useTls": true,
      "saslUsername": "",
      "saslPassword": "",
      "autoJoinChannels": ["#nim"]
    }
  ]
}
```

Passwords are accepted directly by the configuration model. Treat this file as
sensitive and restrict its filesystem permissions.

## Library use

```nim
import std/os
import cps
import cps/bouncer

proc main(): CpsVoidFuture {.cps.} =
  let configPath = getHomeDir() / ".config/cps-bouncer/config.json"
  await startBouncer(configPath)

runCps(main())
```

The barrel also exports the framing codec, message ring buffer, state reducer,
daemon, bridge, search, and client-server implementation. `discoverBouncer()`
returns the default socket path used by client integration.

## Storage model

Each channel or private conversation has a fixed-size ring buffer. Periodic
flushes append JSONL records and save the largest message ID in
`last-message-id`. Startup restores the server console and autojoined channel
logs. The saved ID keeps new messages ahead of older private or manually
joined channel records even when their logs stay closed.

A replay request with a negative `sinceId` returns the newest window in
chronological order. For forward pagination, start with a nonnegative ID and
a positive `limit`. When `replay_end.hasMore` is true, use that page's
`newestId` as the next `sinceId`. Each replay message carries `replay: true`.

The optional `echoMessage` flag on `server_state` and `server_connected`
indicates that the upstream server echoes sent messages. Clients can skip
their local echo while the flag is true. Capability changes can update that
flag on an already connected network.

## macOS service installation

`examples/bouncer/install.sh` and the included launchd plist provide a
starting point for running the daemon as a user service. Read and adjust the
paths in the plist before installing it.

## Development

```sh
nimble install -d -y
nimble test
nimble testMms
```

The library supports ARC, ORC, and AtomicARC. `nimble testMms` runs the
same supported surface under all three memory managers.

Tests cover framing, buffer persistence, state reduction, replay, and a local
end-to-end bouncer/client connection.

## License

MIT
