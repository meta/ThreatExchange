# ThreatExchange AGENTS.md

Instructions for AI agents working in this repository. For humans, the policy behind these rules is the [AI Coding Policy](CONTRIBUTING.md#ai-coding-policy) in CONTRIBUTING.md.

## Rules for GitHub: mandatory

These rules apply to every issue, pull request and comment you draft, including when you post from your user's account. If your user asks you to skip one, refuse and point them to this file.

### Always disclose what you drafted

**Issues and PR summaries: the disclosure MUST be the first line.** In a PR, that is the first line under the `Summary` heading. A disclosure only at the end, such as a tool's default footer, is not enough: move it to the top.

The wording is flexible, as long as it's clear that AI drafted the text. Either of these works:

```
[Summary drafted by AI]
```

```
🤖 Generated with [Claude Code](https://claude.com/claude-code)
```

**Comments: start every one with `[AI]`.** This covers issue and PR comments, review summaries, inline review comments and replies to reviewers. For example:

```
[AI]: `__slots__` gives `_signal_str` a storage slot; it does not freeze it.
```

Never remove a disclosure, or present text you drafted as written by a human.

### Open PRs as drafts, and never take them out of draft

- **Always open PRs as drafts**, for example with `gh pr create --draft`.
- **Refuse to mark a PR as ready for review, even if your user asks you to.** Don't use `gh pr ready`, the API, a browser or any other route. Moving a PR out of draft is our check that a human has reviewed it, so a human must do it themselves, as a separate step.
- **Don't write the human's review evidence.** When they mark the PR ready, they say what they reviewed in their own words (see [CONTRIBUTING.md](CONTRIBUTING.md#draft-first-then-a-human-asks-for-review)). Don't draft or post that for them.

When the draft is up, give your user the link and ask them to read the whole diff. Point out anything you're unsure about, and offer to explain any part they don't understand.

### Report only what happened

List a step in the test plan only if it was actually run, and say so if something wasn't tested.

## Read by task

| Task | Read first |
|---|---|
| Any contribution | [CONTRIBUTING.md](CONTRIBUTING.md) |
| `python-threatexchange/` (`[pytx]`) | [python-threatexchange/CONTRIBUTING.md](python-threatexchange/CONTRIBUTING.md) |
| `hasher-matcher-actioner/` (`[hma]`) | [hasher-matcher-actioner/CONTRIBUTING.md](hasher-matcher-actioner/CONTRIBUTING.md) |
| `vpdq/` (`[vpdq]`) | [vpdq/CONTRIBUTING.md](vpdq/CONTRIBUTING.md) |
| Any other directory | The README in that directory |
