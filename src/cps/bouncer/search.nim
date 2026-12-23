## CPS IRC Bouncer - Message Search
##
## Search across all message buffers matching text, nick, channel, and server filters.

import std/[tables, strutils]
import ./types
import ./buffer

type
  SearchQuery* = object
    text*: string           ## Text pattern (substring match, case-insensitive)
    nick*: string           ## Filter by source nick (case-insensitive)
    channel*: string        ## Filter by channel (case-insensitive)
    serverName*: string     ## Filter by server name (case-insensitive)
    limit*: int             ## Max results (default 50)
    before*: int64          ## Messages before this ID
    after*: int64           ## Messages after this ID

  SearchResult* = object
    messages*: seq[BufferedMessage]
    hasMore*: bool

proc matchesQuery(msg: BufferedMessage, query: SearchQuery, needle: string): bool =
  if msg.kind notin ["privmsg", "notice", "action"]: return false
  # Channel filter
  if query.channel.len > 0:
    if cmpIgnoreCase(msg.target, query.channel) != 0:
      return false

  # Nick filter
  if query.nick.len > 0:
    if cmpIgnoreCase(msg.source, query.nick) != 0:
      return false

  # ID range filters
  if query.before > 0 and msg.id >= query.before:
    return false
  if query.after > 0 and msg.id <= query.after:
    return false

  # Text filter (substring, case-insensitive)
  needle.len == 0 or needle in msg.text.toLowerAscii()

proc searchBuffers*(bouncer: Bouncer, query: SearchQuery): SearchResult =
  ## Search across all message buffers matching the query.
  let limit = if query.limit > 0: query.limit else: 50
  result.messages = @[]
  result.hasMore = false

  let needle = query.text.toLowerAscii()
  for key, rb in bouncer.buffers:
    if query.serverName.len > 0:
      let sep = key.find(':')
      if sep >= 0 and cmpIgnoreCase(key[0 ..< sep], query.serverName) != 0: continue
    for msg in rb.messages:
      if matchesQuery(msg, query, needle):
        result.messages.add(msg)
        if result.messages.len > limit:
          result.hasMore = true
          result.messages.setLen(limit)
          return
