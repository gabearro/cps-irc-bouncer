## CPS IRC Bouncer - Message Buffer
##
## Per-channel ring buffer with JSONL disk persistence.
## Messages are stored in a fixed-size circular buffer in memory and
## periodically flushed to append-only JSONL files on disk.

import std/[os, json, strutils, tables, deques]
import ./types
import ./protocol

# ============================================================
# Ring buffer operations
# ============================================================

proc newMessageRingBuffer*(capacity: int): MessageRingBuffer =
  ## Create a new ring buffer with the given capacity.
  let size = max(1, capacity)
  MessageRingBuffer(
    buf: newSeq[BufferedMessage](size),
    head: 0,
    count: 0,
    capacity: size,
    lastFlushedId: 0,
  )

proc push*(rb: MessageRingBuffer, msg: BufferedMessage) =
  ## Add a message to the buffer. Overwrites oldest when full.
  rb.buf[rb.head] = msg
  rb.head = (rb.head + 1) mod rb.capacity
  if rb.count < rb.capacity:
    rb.count += 1

proc isEmpty*(rb: MessageRingBuffer): bool =
  rb.count == 0

proc len*(rb: MessageRingBuffer): int =
  rb.count

proc newestId*(rb: MessageRingBuffer): int64 =
  ## Return the ID of the most recent message, or 0 if empty.
  if rb.count == 0:
    return 0
  let idx = (rb.head - 1 + rb.capacity) mod rb.capacity
  rb.buf[idx].id

proc oldestId*(rb: MessageRingBuffer): int64 =
  ## Return the ID of the oldest message, or 0 if empty.
  if rb.count == 0:
    return 0
  let startIdx = (rb.head - rb.count + rb.capacity) mod rb.capacity
  rb.buf[startIdx].id

iterator messages*(rb: MessageRingBuffer): lent BufferedMessage =
  let start = (rb.head - rb.count + rb.capacity) mod rb.capacity
  for i in 0 ..< rb.count:
    yield rb.buf[(start + i) mod rb.capacity]

proc getAllMessages*(rb: MessageRingBuffer): seq[BufferedMessage] =
  ## Return all messages in chronological order.
  result = newSeqOfCap[BufferedMessage](rb.count)
  for msg in rb.messages:
    result.add msg

proc getMessagesSince*(rb: MessageRingBuffer, sinceId: int64,
                       limit: int = 500): seq[BufferedMessage] =
  ## Return messages with id > sinceId, up to limit.
  if limit <= 0 or sinceId >= rb.newestId(): return
  result = newSeqOfCap[BufferedMessage](min(limit, rb.count))
  for msg in rb.messages:
    if msg.id > sinceId:
      result.add msg
      if result.len >= limit: break

proc getRecentMessages*(rb: MessageRingBuffer,
                        limit: int = 500): seq[BufferedMessage] =
  ## Return the newest messages, preserving chronological order.
  let wanted = min(max(limit, 0), rb.count)
  result = newSeqOfCap[BufferedMessage](wanted)
  let startIdx = (rb.head - wanted + rb.capacity) mod rb.capacity
  for i in 0 ..< wanted:
    result.add rb.buf[(startIdx + i) mod rb.capacity]

# ============================================================
# JSONL disk persistence
# ============================================================

proc ensureDir(path: string) =
  ## Create directory and parents if they don't exist.
  if not dirExists(path):
    createDir(path)

proc logFilePath*(logDir, serverName, target: string): string =
  ## Compute the JSONL log file path for a given server:channel.
  let safeName = serverName.replace("/", "_").replace(":", "_")
  let safeTarget = target.replace("/", "_").replace(":", "_").toLowerAscii()
  ensureDir(logDir)
  logDir / (safeName & "_" & safeTarget & ".jsonl")

proc flushToDisk*(rb: MessageRingBuffer, logDir, serverName, target: string) =
  ## Append new messages (since lastFlushedId) to the JSONL log file.
  if rb.newestId() <= rb.lastFlushedId: return
  let path = logFilePath(logDir, serverName, target)
  let startIdx = (rb.head - rb.count + rb.capacity) mod rb.capacity

  var lines: seq[string] = @[]
  for i in 0 ..< rb.count:
    let idx = (startIdx + i) mod rb.capacity
    if rb.buf[idx].id > rb.lastFlushedId:
      lines.add($bufferedMessageToJson(rb.buf[idx]))

  if lines.len > 0:
    let f = open(path, fmAppend)
    try:
      for line in lines:
        f.writeLine(line)
    finally:
      f.close()
    rb.lastFlushedId = rb.newestId()

proc loadFromDisk*(logDir, serverName, target: string,
                   capacity: int): MessageRingBuffer =
  ## Load the last `capacity` messages from the JSONL log file.
  ## Returns a new ring buffer populated with the loaded messages.
  result = newMessageRingBuffer(capacity)
  let path = logFilePath(logDir, serverName, target)
  if not fileExists(path):
    return

  # Retain only the requested tail of the append-only archive.
  if capacity <= 0: return
  var recent = initDeque[string]()
  for line in lines(path):
    if line.len > 0:
      if recent.len == capacity: discard recent.popFirst()
      recent.addLast(line)
  for line in recent:
    try:
      let msg = jsonToBufferedMessage(parseJson(line))
      result.push(msg)
    except CatchableError:
      discard  # Skip malformed lines

  if result.count > 0:
    result.lastFlushedId = result.newestId()

# ============================================================
# Per-client delivery tracking persistence
# ============================================================

proc clientDeliveryPath(logDir, clientName: string): string =
  let safeName = clientName.replace("/", "_").replace(":", "_")
  let dir = logDir / "clients"
  if not dirExists(dir):
    createDir(dir)
  dir / (safeName & ".json")

proc loadClientDeliveryIds*(logDir, clientName: string): Table[string, int64] =
  ## Load per-client delivery tracking from disk.
  result = initTable[string, int64]()
  if clientName.len == 0:
    return
  let path = clientDeliveryPath(logDir, clientName)
  if not fileExists(path):
    return
  try:
    let j = parseJson(readFile(path))
    if j.kind == JObject:
      for key, val in j.pairs:
        result[key] = val.getBiggestInt()
  except CatchableError:
    discard

proc saveClientDeliveryIds*(logDir, clientName: string, ids: Table[string, int64]) =
  ## Save per-client delivery tracking to disk.
  if clientName.len == 0:
    return
  let path = clientDeliveryPath(logDir, clientName)
  var j = newJObject()
  for key, val in ids:
    j[key] = newJInt(val)
  writeFile(path, $j)
