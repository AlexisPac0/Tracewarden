# 0028. The tokens of developers

- Status: Accepted
- Date: 2026-12-23

## Context

A bad package of `npm` does not stop at the browser. The worms of 2025 and 2026 looked for what a developer leaves in their
home: the token that publishes packages, the one of GitHub, the keys of AWS. With them they published themselves in the packages
of their victim, and went on. [ADR 0022](0022-who-reads-secrets.md) tells who opens passwords and private keys, but not these.

They are harder. The browser alone reads its cookies; `~/.npmrc` is read by `npm`, which is `node`, and the thief is `node` too.

## Decision

### Three more kinds of secrets

| `target.secret` | Files, in each home |
| --- | --- |
| `package_token` | `.npmrc`, `.yarnrc.yml`, `.pypirc`, `.cargo/credentials.toml`, `.config/pnpm/auth.ini` |
| `git_token` | `.git-credentials`, `.config/git/credentials`, `.config/gh/hosts.yml`, `.config/glab-cli/config.yml` |
| `server_key` | AWS, Google Cloud, Azure, Terraform, Kubernetes, and the registries of Docker and Podman |

They are watched as the others are, with one difference: **the home itself is not**, only the files there. A shell reads
`.bashrc` in it each time it starts, and would wait for us. A token written anew is found within 30 seconds.

### One rule for each kind, as each has its readers

TW-FIL-016, 017 and 018. `node` may read the token of `npm`, and no other. An interpreter is in the list of honest readers
only when the tool cannot work without it, as anything can run in it: `aws` from the packages of Fedora is `python3`, so it raises
an alert until its owner says so.

### Three kinds at once are a thief

A tool reads its own token. A thief takes all it finds. TW-FIL-019 tells when **one program opens three kinds of secrets within
a minute**, whoever it is: this sees `node`, which may read `~/.npmrc`, go on to GitHub and AWS. Counting kinds rather than files
takes `distinct`, added to the format of rules ([ADR 0012](0012-rule-format.md)).

### The owner's programs, in a list of their own

`[tokens] allow`, beside `[secrets] allow`. A program written in `node` that speaks to AWS has a good reason to read these keys. It has
none to read the passwords of the browser, and a single list would give it both. The other way round is fine: a backup in `[secrets]`
reads the tokens too.

## Consequences

- **`node` that reads `~/.npmrc` alone is not told**, whoever it works for. This is the token that these worms want most.
  The defence is a token that asks for a second factor, or none in the file: the sheet says so.
- A `node` of `nvm` or of another manager of versions lives in the home, where anyone can replace it. It is not in the list, and
  raises an alert until its owner adds its folder.
- Files elsewhere are not known: `KUBECONFIG`, `AWS_SHARED_CREDENTIALS_FILE`, `.npmrc` and `.env` in a project. Neither are the tokens
  in the variables of the environment, which are in no file.
- `~/.netrc` is left out: every program in Python that uses `requests` opens it at each request.

## Alternatives considered

- **Knowing the script and not only the interpreter**: `npm` rather than `node`. What a process says of its arguments can
  be changed by the process, and `npm` does. The kernel knows the script when it starts ([ADR 0027](0027-which-programs-start.md)), but
  not through `#!/usr/bin/env`, which is how `npm` starts. To come back to.
- **Not telling when the parent is a terminal**: `npm install` is typed in one, and the thief is its child.
