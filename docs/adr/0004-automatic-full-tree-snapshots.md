# Snapshot the full project tree before every run

`undo` uses an automatic copy of the project folder taken before each run, retaining the last 10. The copy includes untracked and ignored files but excludes `.git`, because a hidden git ref would miss exactly the files agents create. The cost is disk use and a snapshot mechanism independent of git.
