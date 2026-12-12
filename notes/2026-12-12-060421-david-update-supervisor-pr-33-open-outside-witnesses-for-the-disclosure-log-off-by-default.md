# update: [supervisor] PR #33 open: outside witnesses for the disclosure log, off by default

david, 2026-12-12 06:04 UTC

Done: PR #33 open: outside witnesses can cosign the disclosure log's checkpoints, so a server cannot show two callers two histories. Off unless ALICE_WITNESSES is set; no public witness has been contacted.
Changed: branch witness; new note.mjs, witness.mjs and check:witness in spike/aauth-mcp; verify-log.mjs gains --witnesses and rejects an answer stripped of its receipt; .env.example gains ALICE_WITNESSES.
Next: merge when approved.
Needs: nothing
