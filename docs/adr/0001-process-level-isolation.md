# Process-level isolation instead of containers or microVMs

agentbox targets solo developers who want near-zero startup cost and direct access to the project folder. We chose process-level isolation (bubblewrap and Landlock on Linux and WSL2) and excluded a custom VMM, a per-session kernel, and a private Docker daemon from v1. The trade-off is a weaker isolation boundary than a microVM in exchange for no daemon to manage and no virtual machine to boot.
