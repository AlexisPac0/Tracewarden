# Detection rules

One YAML file per rule, named after its catalogue ID (for example `TW-IDN-002.yml`), with its
test events next to it:

```text
rules/
└── identity/
    ├── TW-IDN-002.yml              # the rule
    └── TW-IDN-002.tests/
        ├── positive-*.json         # events that must trigger it
        └── negative-*.json         # events that must not
```

`cargo xtask test-rules` checks every rule against its test events. The rule format is defined in
phase P1; Sigma rules are supported from phase P3.
