# Contributing

Thank you for helping. Small, focused pull requests are easiest to review.

- Node.js 22.5 or newer. No runtime or dev dependencies, only the standard library.
- Run `node --test` and `node bin/onehop.js attack` before you open a pull request. Tests must not
  use the network; start loopback servers inside the test instead.
- Code must run unchanged on Windows, macOS and Linux. Use `path.join`, spawn through
  `src/proc.js` with argument arrays and `shell: false`, and `os.tmpdir()` for temp files.
- A change to the pass format, the canonical form, the policy language or the verifier order is
  a decision that is hard to reverse. It needs an ADR in `docs/adr/` and a new attack or test.
- A new attack belongs in `src/attack/suite.js` with its expected rejection code.
- A prompt change is a new versioned file in `src/prompts/` and a new `PROMPT_VERSION`.
- Docs, comments and messages use plain sentences, no dash characters as punctuation, no emoji.
