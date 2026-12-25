# Contributing

Thanks for helping with OpsyBots. Bug reports, ideas and pull requests are all welcome.

OpsyBots is looked after by one person, so an answer can take a few days.

## Reporting a bug or suggesting an idea

Open an [issue](https://github.com/opsybots/opsybots/issues/new/choose). **Take out account numbers, resource names
and anything else private first**, because issues are public.

For a security problem, don't open an issue. Report it privately, as [SECURITY.md](SECURITY.md) explains.

## Sending a change

1. For anything bigger than a small fix, open an issue first, so you don't build something we can't take.
2. Fork this repository, make your change on a branch, and add a test for it.
3. Run the tests for what you changed (below), and open a pull request that says what it changes and why.

### How your change gets in

We build OpsyBots in a private repository, and each release copies the code here. So your pull request won't show as
merged. Instead:

1. We review it here, like any pull request.
2. When it's accepted, we copy it into the private repository, with you named as an author of the commit.
3. We close the pull request with a note. Your change appears here with the next release, and the release notes
   credit you.

### Running the tests

| You changed | Run |
|---|---|
| An agent | In `agents/<name>/`: `uv venv && uv pip install -e ".[dev]"`, then `.venv/bin/pytest tests/ -q` and `.venv/bin/ruff check .` |
| The code every agent shares | In `shared/opsybots_agents/`: the same commands |
| The dashboard | In `tools/dashboard/`: `pnpm install`, then `pnpm typecheck` and `pnpm test` |
| A CloudFormation template | `make check-agents` and `make cfn-lint` |
| `agents.manifest.json` | `make sync-agents`, then `make check-agents` |

None of them needs an AWS account. The same tests run on every pull request. The agents need Python 3.12 and
[uv](https://docs.astral.sh/uv/), the dashboard needs Node.js 24 or later and [pnpm](https://pnpm.io), and the `make`
commands need `python3 -m pip install pyyaml botocore` first.
[docs/development.md](docs/development.md) explains how the agents work, and
[tools/dashboard/README.md](tools/dashboard/README.md) does the same for the dashboard.

### What to know before you start

- **The agents never change a resource they scan.** We won't take a change that has an agent fix something itself.
- **Code does the counting, not the AI.** Every count and dollar figure is worked out in Python.
- **A new permission needs a reason.** Say in the pull request what the new permission is for.
- **Every source file starts with `SPDX-License-Identifier: Apache-2.0`** in a comment.

## Comments that mention a "spec"

Some comments point at design notes, such as "spec 4.3" or "G spec 12.7", or at an issue number that isn't here.
Those are in the private repository, and you don't need them: the comment should make sense without them. If one
doesn't, that's worth an issue.

## License

Everything in this repository is under the [Apache License 2.0](LICENSE). There is no agreement to sign: when you
send a change, section 5 of that license already covers it.
