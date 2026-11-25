# Daemon runs are an explicit no-orphans exception

Daemon mode keeps a process tree alive after the CLI exits so `attach` can reconnect later. This is the only exception to the no-orphans invariant: the run must be explicitly daemonized, and termination requires an explicit stop command. We accepted the exception because tmux-like attachment cannot coexist with unconditional cleanup on exit.
