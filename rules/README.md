# Detection rules

One TOML file per rule, in format `tw.rule/1`, named after its catalogue ID (for example
`TW-IDN-002.toml`), with its test events next to it:

```text
rules/
└── identity/
    ├── TW-IDN-002.toml             # the rule
    └── TW-IDN-002.tests/
        ├── positive-*.jsonl        # the rule fires at least once on these events
        └── negative-*.jsonl        # the rule never fires on these
```

A test file holds `tw.event/2` events, one per line with no blank line, so a file can hold a
sequence such as five failed logins; at most 1 MiB and 10 000 events. Each file is fed in order
to a fresh rule state, so files never add up, with a clock at the newest event time so far.
`cargo xtask test-rules` checks every rule against its test events, and checks
that its learning sheet (`learn/<topic>.md`) exists and that its ID is in
[docs/FEATURES.md](../docs/FEATURES.md).

A rule names its events' category and the fields it tests, by their path in the event's JSON:

```toml
format = "tw.rule/1"
id = "TW-IDN-901"
title = "Failed login as root from a remote host"
severity = "medium"
attack = ["T1110.001"]
learn = "ssh-bruteforce"
category = "authentication"

[[match]]
field = "target.outcome"
equals = "failure"

[[match]]
field = "target.user"
equals = "root"

[[except]]
field = "target.source_ip"
cidr = ["10.0.0.0/8", "192.168.0.0/16"]
```

The fields, operators, limits and the reasons behind them are in
[ADR 0012](../docs/adr/0012-rule-format.md). IDs 900 to 999 are reserved for test fixtures in
every domain and are refused here. Sigma rules will be imported from phase P3.
