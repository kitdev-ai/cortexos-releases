# The dashboard

The dashboard is part of `cortexd` and runs at `http://127.0.0.1:9470/`. It listens on loopback only and loads nothing from the
internet.

```bash
cortex dashboard status       # the address, whether it answers, whether control and chat are allowed
cortex dashboard open         # opens the browser; over SSH it prints the URL and the tunnel command
```

From another machine: `ssh -L 9470:127.0.0.1:9470 <host>`, then open the same address in your browser.

## What you see

- **Nine pages:** Overview, Machine, Timeline, Projects, Agents, Investigations, Workspaces, Search and Config.
- **Ten built-in boards:** causal topology, predictive health, GPU and vLLM, Docker containers, PostgreSQL, systemd health,
  projects, agents, hygiene digest, and actions with their rollbacks. Some stay empty until there is data, for example the
  PostgreSQL board. The agent can add boards of its own from a fixed set of components, without HTML or scripts.

All times are in UTC. `—` means that a value is not known, not that it is zero.

## Signing in

Without signing in you see the state of the machine, but no projects, sessions or commands of any user. There are two ways to
see more:

**With a token (read-only).** `sudo cortex daemon token` shows where the API token is stored and how to read it. Choose
"Set token" on the sign-in card and paste it.

**With a sign-in link.** This works only when you allow control or chat in the browser. In `/etc/cortexos/config.toml`:

```toml
[dashboard]
allow_web_control = true      # approve, reject, roll back and stop the agent
allow_web_chat = true         # chat with the agent
```

Restart `cortexd`, then run `cortex dashboard login` in a terminal you opened yourself. The link works once and for 60 seconds.
High-risk approvals still need a terminal. While both settings are `false`, the default, the dashboard answers every
request that would change something with `405`.

If something does not work, see [troubleshooting.md](troubleshooting.md#the-dashboard).
