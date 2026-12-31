# The agent: models, skills, budgets and approvals

`cortex-agent` answers questions about the machine and proposes repairs, using a language model you choose. It is
installed with CortexOS but **off until you start it**. Everything else in CortexOS works without it.

It is a separate process with its own system user and no rights on the host. It can only ask `cortexd` for a fixed set
of actions, and `cortexd` checks each one.

- [Start it](#start-it)
- [Ask and chat](#ask-and-chat)
- [How much it may do alone](#how-much-it-may-do-alone)
- [Approve, undo, stop](#approve-undo-stop)
- [Skills](#skills)
- [Token budgets](#token-budgets)
- [Notifications](#notifications)

## Start it

1. Name the model in `/etc/cortexos/agent/agent.toml` (`sudoedit` it; only root and the agent can read it):

   ```toml
   [provider]
   kind = "openai_compatible"               # vLLM, llama.cpp server, LM Studio, hosted APIs; or "anthropic"
   base_url = "http://127.0.0.1:8000/v1"
   model = "your-model-name"
   api_key = ""                             # leave empty for a local model
   ```

   The agent may connect only to the port in `base_url` (and to DNS). Restart it after an edit.

2. Check that `owner_uid` under `[agent]` in `/etc/cortexos/config.toml` is your uid (`id -u`). The agent's commands
   and file reads run as that user. `sudo sh install.sh` sets it on a new installation; packages do not. After a
   change, run `sudo systemctl restart cortexd`.

3. Let your user talk to the agent, and start it:

   ```bash
   sudo usermod -aG cortex-agent-ipc "$USER"       # then log in again
   sudo systemctl enable --now cortex-agent.service
   cortex agent status
   ```

A remote model sees what the agent sends it. Secrets are redacted first, but use a local model if nothing may leave the
machine.

## Ask and chat

```bash
cortex ask "what is using port 5432?"
cortex explain last-failure
cortex chat                                  # a conversation; it can also propose changes
cortex ask --offline "which services failed?"   # an answer from the evidence, without a model
```

`cortex ask` and `cortex explain` only read. In a pipe or with `--json`, `cortex explain` uses no model.

## How much it may do alone

`cortex agent mode` shows the mode, and `cortex agent mode <mode>` changes it. Only a person at a terminal can change it.

| Mode | Reading | Changes |
|---|---|---|
| `observe` | yes | none |
| `ask` (default) | yes | tested in a copy-on-write sandbox where possible, then they wait for your approval |
| `auto_safe` | yes | ordinary changes run and can be undone; high-risk ones and commands that change something as root wait for you |
| `full_auto` | yes | everything runs without a question, except changes to CortexOS itself |

The files, configuration and database of CortexOS are out of reach for the agent in every mode. In `full_auto`, and for a
high-risk command you approved, a command can change almost anything else on the machine. Use `full_auto` only where
you accept that.

## Approve, undo, stop

```bash
cortex approve list
cortex approve show <id>          # the full request, its risk and when it expires
cortex approve accept <id>        # or: reject <id>
cortex rollback list
cortex rollback apply <id>
cortex agent stop                 # ends the agent and every command it runs, and refuses new ones
cortex agent mode ask             # lifts the stop
```

- An approval holds only for exactly what you saw. If the file or the host changed since, it is refused.
- A rollback is refused when somebody edited the file after the agent did. Nothing is overwritten silently.
- A service that does not come back after a change by the agent is rolled back automatically.
- `HUMAN_REQUIRED` means that the command was run by an agent, or in a terminal that an agent started. Run it in a
  terminal you opened yourself. `sudo` does not change this.
- Programs that you let the agent deploy keep running after `cortex agent stop`. Stop one with
  `cortex agent programs stop <name>`.

## Skills

The agent's instructions are 14 Markdown files in `/usr/share/cortexos/skills`. `cortex agent skills` lists what is loaded.

| Skill | Purpose | Budget |
|---|---|---|
| `ask`, `explain`, `operator-chat` | your questions and conversations | interactive |
| `terminal-companion` | explains a failed shell command and offers a fix you can edit | interactive |
| `night-watch` | looks into an alert, tests a fix and proposes it | background |
| `onboarding` | first inventory of the host, once | background |
| `wiki-synth`, `session-digest`, `lessons-procedures` | write the summaries in the `/cortex` wiki | background |
| `hygiene-digest`, `causal-topology`, `chief-of-staff` | machine hygiene, dependency map, briefing for coding agents | background |
| `crystallize-program` | turns a repeated fix into a small program that needs no tokens | background |
| `dreaming-consolidation` | learns your preferences while the machine is idle | background |

To change one, copy it and edit the copy. It is picked up without a restart, and upgrades and rollbacks leave it alone:

```bash
sudo cp /usr/share/cortexos/skills/night-watch.md /etc/cortexos/agent/skills/
sudoedit /etc/cortexos/agent/skills/night-watch.md
cortex agent skills               # says "override", or why the file was refused
```

If your copy has a mistake, the shipped skill stays active. A skill cannot give the agent more rights. `max_run_tokens` at
the top of a skill limits what one run may use. In 4.0.2 every shipped skill has such a limit.

## Token budgets

What you wait for (**interactive**) and what the agent does by itself (**background**) are counted separately where tokens
cost nothing. With a paid provider there is one hard total. These are the defaults of 4.0.2:

| Model | Interactive | Background | Hard total |
|---|---|---|---|
| **Local**: on this machine, no real `api_key` | 2,500,000 per hour, 15,000,000 per day | 2,500,000 per hour, 30,000,000 per day | none beyond the two pools |
| **Paid**: a remote address, or a real `api_key` | inside the total | inside the total, and stops at 1,500,000 per hour so that you can still ask | **2,000,000 per hour, 20,000,000 per day** |

**With a paid provider, set your own limit.** The default is a ceiling and not an estimate, but 20 million tokens a day can cost
real money. In `/etc/cortexos/config.toml`:

```toml
[agent.budget]
hourly_tokens = 300000        # changing either value makes both hard totals over everything
daily_tokens = 3000000
```

Restart the agent afterwards (`sudo systemctl restart cortex-agent`). `cortex agent status` shows the limits in force, what
was used and why the last runs stopped.

- **After an upgrade,** a `config.toml` that still has the four unchanged values of 4.0.0 (`200000`, `2000000`, `50000`, `200000`) gets the
  new limits, although the file shows the old numbers. If you want a total of about that size, write other numbers, as in the example. A
  budget in which you changed any of the four stays as you wrote it.
- **A gateway on this machine that holds a paid key itself** and asks the agent for none looks like a local model. Set
  `hourly_tokens` or `daily_tokens` yourself in that case.

## Notifications

Alerts can go to Telegram, Slack or ntfy. All channels are off by default. Set them up in `/etc/cortexos/alerts.toml` (readable
by root only) and restart `cortexd`. Webhook and Apprise channels are not implemented yet.
