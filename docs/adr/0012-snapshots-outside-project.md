# Store undo snapshots outside the project folder

Snapshots live in the agentbox data directory, never inside the folder a run may modify. This prevents an agent from tampering with its own rollback points. The cost is that snapshots are not carried with the project when it is copied or shared.
