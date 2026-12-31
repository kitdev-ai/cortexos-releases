# Troubleshooting

Start with these three:

```bash
cortex doctor                                        # every check, and the support tier with its reason
systemctl status cortexd cortex-agent
journalctl -u cortexd -b --no-pager | tail -n 100
```

## The daemon and `/cortex`

| Problem | What to do |
|---|---|
| `cortex` cannot reach the daemon (exit code 6) | `sudo systemctl enable --now cortexd`. Packages do not start it for you |
| Permission denied on the socket | `sudo usermod -aG cortex "$USER"`, then log in again |
| `/cortex` is empty or missing | `cortex doctor` shows the check `cortexfs`. Load FUSE with `sudo modprobe fuse` and restart `cortexd` |
| eBPF is off, or the tier is lower than you expected | `cortex doctor` names the missing kernel feature. See [compatibility.md](compatibility.md) |
| "read-only safe mode" | The disk is nearly full, or a write budget was reached. Free some space, then run `sudo cortex daemon safeguards status` |

## The agent

| Problem | What to do |
|---|---|
| `cortex agent status` ends with exit code 4 | Join the group it names (`cortex-agent-ipc`), then log in again |
| The agent does not start or cannot reach the model | `journalctl -u cortex-agent -b`. Check `base_url` and `model` in `/etc/cortexos/agent/agent.toml`, then restart the agent |
| Every action on the host is refused | `owner_uid` is not set. See [agent.md](agent.md#start-it) |
| `HUMAN_REQUIRED` | An agent started this terminal. Open one yourself. `sudo` does not help, and that is intended |
| A run stopped with `BUDGET_EXCEEDED` | `cortex agent status` shows which limit was reached: the hour, the day, or one run. See [Token budgets](agent.md#token-budgets) |
| The limits differ from those in `config.toml`, or from the documentation | A changed value is a hard limit; the unchanged values of 4.0.0 count as the new defaults. See [Token budgets](agent.md#token-budgets) |
| No model available | `cortex ask --offline` and `cortex explain --offline` work without one |
| `cortex ask` fails after going back to 4.0.0 | The 4.0.0 installer left the newer skills in place. Run `--rollback` with the 4.0.2 installer instead. See [Rolling back](install.md#rolling-back) |

## The dashboard

| Problem | What to do |
|---|---|
| Nothing answers on port 9470 | `cortex dashboard status`. The API must be on: `enabled = true` under `[api]` in `config.toml` |
| `cortex dashboard login` says there is nothing to sign in for | The dashboard is read-only. Use a token, or allow control or chat. See [dashboard.md](dashboard.md#signing-in) |
| The sign-in link does not work | It works once and for 60 seconds. Run the command again |
| `405` | The request would change something, and control from the browser is off |

## A secret is visible

CortexOS removes known kinds of secrets before it stores or shows anything, but it cannot recognize every one. Not recognized in
recorded commands: `mysql -pSECRET`, `curl --proxy-user name:password`, `http -a name:password`, and a password given alone after
`-u` or `-H` to a program that CortexOS does not know. Pass such values through the environment or a file.

If you find another case, please report it privately as described in [SECURITY.md](../SECURITY.md). Do not include the real secret.

## Reporting a problem

Open an [issue](https://github.com/kitdev-ai/cortexos-releases/issues/new/choose) with `cortex doctor --json`, `uname -r` and your
distribution. Look through the output for anything private first.
