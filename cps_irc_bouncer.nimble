version = "1.0.1"
author = "Gabriel Arrouye"
description = "Persistent IRC bouncer built on the CPS Nim runtime."
license = "MIT"
srcDir = "src"
skipDirs = @["tests", "examples", "benchmarks", ".github", "scripts"]

requires "nim >= 2.0.0"
requires "https://github.com/gabearro/cps-runtime == 1.1.1"
requires "https://github.com/gabearro/cps-irc == 1.0.1"

task test, "Run the project test suite":
  exec "nim c -r tests/bouncer/test_bouncer_protocol.nim"
  exec "nim c -r tests/bouncer/test_bouncer_buffer.nim"
  exec "nim c -r tests/bouncer/test_bouncer_state.nim"
  exec "nim c -r tests/bouncer/test_bouncer_integration.nim"
  exec "nim c -r tests/bouncer/test_bouncer_e2e.nim"

task testMms, "Run the bouncer under ARC, ORC, and AtomicARC":
  for mm in ["arc", "orc", "atomicArc"]:
    exec "nim c -r --threads:on --mm:" & mm & " tests/bouncer/test_bouncer_protocol.nim"
    exec "nim c -r --threads:on --mm:" & mm & " tests/bouncer/test_bouncer_buffer.nim"
    exec "nim c -r --threads:on --mm:" & mm & " tests/bouncer/test_bouncer_state.nim"
    exec "nim c -r --threads:on --mm:" & mm & " tests/bouncer/test_bouncer_integration.nim"
    exec "nim c -r --threads:on --mm:" & mm & " tests/bouncer/test_bouncer_e2e.nim"
