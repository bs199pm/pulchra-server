# Standalone server

Follow the root migration plan and the active SRV package. Existing applications
are read-only during this track. Never require their source or runtime to build
or operate this project. User private keys and decryptors belong only in external
test-client targets, never the production server executable.

Run Rust compilation/tests through `python tools/cargo_guard.py run -- ...`.
Run guard `status` before/after verification and `policy` after tooling edits.
Keep the copied guard's 60 GiB cache limit and 15 GiB free-space reserve. Do not
set build target directories manually or replace the regular `target` sentinel.

Verify the actual executable with real PostgreSQL and legitimate API clients.
Record exact artifacts, results and limitations in test-results and root progress.
Never report health/lifecycle checks as encrypted-message delivery acceptance.
