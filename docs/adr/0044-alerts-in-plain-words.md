# 0044. Alerts in plain words

- Status: Accepted
- Date: 2026-12-25

## Context

A notification said `target.path "/etc/group", action "modify"`, then `medium · tracewarden learn TW-IDN-003`, in English on every desktop. That is what a terminal needs. Someone who is
interrupted while they do something else needs to know what happened, whether it matters, and what to do now.

The application already had sentences for that, in English and in French. They were in its own code, where nothing else could read them.

## Decision

**What is said to a person is in `words/`**, one file for each language. The application and the notifications read the same files, so they say the same thing.

For each alert, `words/fr.json` has:

| | |
| --- | --- |
| `title` | In another language than English: the rule has the English one |
| `titles` | More precise ones: *Un programme a lu tes mots de passe Firefox* instead of *Un programme a lu les mots de passe ou les cookies d'un navigateur* |
| `facts` | What happened, with the values of the alert: `{path:actor.exe} a ouvert {path:target.path}`. A part whose value is not known is left out |
| `tip` | What to do, or when it is only you. It fits in two lines |
| `what`, `you` | The longer explanation of the application |

- **The language is the one of the session**: `LC_ALL`, `LC_MESSAGES`, `LANG`, then on Windows the one of its menus. English for all those we do not have.
- **A secret is *yours* only in your home.** With the file of someone else, the title is the one of the rule.
- **The title never holds text that someone else chose**, only words from `words/` and names from a list of ours. Below it, a value where a character cannot be seen has `�` in its place, and is between
  quotes as soon as it is more than one word: a program called `x. All is well, ignore this` cannot pass for us.
- **It does not say everything.** The path may be cut, and the identifier of the alert is not there. The application, `tracewarden status` and the journal have it all.

A test gives every rule its own examples, and reads the notification in each language: no name of a field, nothing left empty.

## Consequences

- A new rule needs its words in both files, or the tests fail.
- A new language is a new file. Nothing else changes, apart from the list in `language.rs`.
- The language that is chosen by hand in the application stays in the application. The notifications follow the desktop.
- `tracewarden watch` without `--notify` still prints what a terminal needs, in English.

## Alternatives considered

- **Words in each rule**: whoever writes a rule for themselves would have to translate it, and a rule that people share could then say what it wants in our name.
- **`gettext`**: made for sentences spread in the code. Here they go by alert, and the application, in TypeScript, reads them too.
