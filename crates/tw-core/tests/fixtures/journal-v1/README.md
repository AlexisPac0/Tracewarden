# Journal written by a `tw.event/1` build

Written once by the code of commit `0e7eeca` (the last `tw.event/1` build), with 4096-byte
segments and a one-hour retention, and never regenerated: it stands for a journal an older
Tracewarden left on disk. `tests/journal_compat.rs` checks that every later build verifies its
whole chain, reads every event and can keep appending to it.

- `journal/`: four segments, records 4 to 26. Record 5 is a prune marker: retention removed the
  first segment (records 1 to 3) after record 4 had started the second. Events include hostile text (a newline, a terminal escape, a
  bidirectional control, emoji), an argv cut at 32 KiB, a file event and a container.
- `events.jsonl`: the 22 events, one per line, as that build wrote them.
- `head.txt`: the sequence number and SHA-256 hash of the newest record.

If a change makes this test fail, the change breaks old journals: fix the change, never the
fixture.
