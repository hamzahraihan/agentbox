# Scope the violation log to observable events

The violation log reports limit hits and protected-path attempts we can instrument; it does not claim a complete feed of denied accesses. Landlock and bubblewrap return EACCES without an event we can observe, so a full denial feed would require tracing machinery outside the v1 design. Document the gap in the README rather than overclaiming.

Filtered-view denials for `.env*` paths are observable and can be approved for
one Run; bubblewrap and Landlock EACCES denials remain silent.
