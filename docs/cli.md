# Command line, SQL and `/cortex`

Every command takes `--json` and `--help`. The command line, the dashboard, MCP and `/cortex` read the same data, always limited
to what your user may see.

To use `cortex` without `sudo`, join the `cortex` group: `sudo usermod -aG cortex "$USER"`, then log in again.

## Commands

| Command | What it does |
|---|---|
| `cortex status`, `cortex doctor` | summary; health checks and the support tier of this machine |
| `cortex machine now\|services\|ports\|gpu\|incidents\|history\|watch` | the machine, live and over time |
| `cortex agents list\|show\|lineage\|handoff\|conflicts` | coding-agent sessions |
| `cortex projects list\|show\|context` | what is known about each project |
| `cortex timeline --last 1h` | what happened, in order |
| `cortex search <text>` | search over episodes, documents and notes; `cortex search note` records one |
| `cortex ask`, `cortex explain`, `cortex chat` | questions and answers; see [agent.md](agent.md) |
| `cortex sql` | read-only SQL, see below |
| `cortex workspace create\|diff\|snapshots\|rollback\|promote\|undo\|discard` | reversible workspaces |
| `cortex exec --workspace <id> -- <command>` | run a command inside a workspace |
| `cortex approve`, `cortex rollback`, `cortex agent` | control the optional agent; see [agent.md](agent.md) |
| `cortex dashboard status\|url\|open\|login` | the web dashboard; see [dashboard.md](dashboard.md) |
| `cortex hook`, `cortex hint`, `cortex companion` | tips for failed shell commands |
| `cortex emit` | report a metric, state, finding or alert from a program of the agent |
| `cortex mcp` | MCP server over stdio, for coding agents |
| `cortex daemon` | configuration, backup, audit check, safeguards, shell completions |

Exit codes for scripts: `0` ok, `1` error, `2` wrong usage, `3` not found, `4` denied, `5` confirmation needed, `6` daemon not
reachable, `7` model not available, `8` conflict, `130` interrupted.

## Tips for failed commands

```bash
eval "$(cortex hook init bash)"     # or zsh; put it into your shell's startup file
cortex companion                    # recent failed commands and their fixes; --once prints them and exits
```

`cortex hook init --help` also covers fish.

## SQL

```bash
cortex sql --tables                                  # all 61 tables and views
cortex sql --schema live_listening_sockets           # the columns of one of them
cortex sql "SELECT local_port, comm FROM live_listening_sockets ORDER BY local_port"
cortex sql "SELECT name, version FROM live_packages WHERE name LIKE 'openssl%'"
```

- 33 tables and 22 views hold what CortexOS recorded.
- 6 `live_*` tables read the machine at that moment: `live_processes`, `live_listening_sockets`, `live_systemd_units`,
  `live_mounts`, `live_containers`, `live_packages`. If one answers `still loading`, run the query again.
- Only reading is possible, with limits on time and rows. Tables that only an operator may read are not shown to others.

## The `/cortex` filesystem

Start with `cat /cortex/README.md`. Each directory has its own `README.md`.

| Path | Contents |
|---|---|
| `/cortex/knowledge/` | the wiki about this machine and your projects; start at `INDEX.md` |
| `/cortex/agents/self/handoff.md` | inside an agent session: what the last agent left for this one |
| `/cortex/machine/`, `/cortex/processes/` | live state |
| `/cortex/projects/`, `/cortex/timeline/` | episodes and failures by project; what happened by day |
| `/cortex/database/` | the SQL schema, a redacted copy of the database, saved queries |
| `/cortex/workspaces/`, `/cortex/control/` | workspaces, status, search and notes |

Almost everything is read-only. File sizes shown by `ls -l` are hints; reading a file always returns all of it.

A coding agent needs no setup. A line like this in its instructions is enough:

> If `/cortex/README.md` exists, read it and `/cortex/agents/self/handoff.md` before you start.
