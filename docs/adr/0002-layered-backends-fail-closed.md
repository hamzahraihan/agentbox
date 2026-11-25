# Layer bwrap and Landlock, and fail closed

A strict run applies both bubblewrap and Landlock: bubblewrap supplies mount, PID, and network namespaces, while Landlock enforces filesystem rules where user namespaces may be restricted. We rejected treating them as alternatives because neither alone covers the full threat model. If either cannot be applied, the run is refused; `--best-effort` may drop individual restrictions but still refuses when no backend is available.
