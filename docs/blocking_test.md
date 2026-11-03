# Enforced blocking test (Phase 12): B-1 to B-4

The rules were set before any run. Only the VM is ever blocked. Run this on the VM's
host-only network, never on the campus or hostel network.

## Before you start
- Commit the working tree (`git status` shows nothing to commit).
- Turn on the VM (host-only, `bridge100` = 192.168.128.1). Turn the macOS firewall and
  stealth mode off, as in Parts 3 and 4.
- Use three terminals: **T1** Mac (enforcer), **T2** Mac (checks), **VM**.

## Baseline (record every output)
T2 (Mac):
```bash
sudo pfctl -s info | head -1                    # B-4 baseline: "Status: Enabled/Disabled ..."
sudo pfctl -s References                        # B-4 baseline: enable tokens (may be none)
sudo pfctl -a com.apple/guardian -s rules       # must be empty
curl -sI https://www.google.com | head -1       # B-3 "before": an HTTP status line
```
VM:
```bash
nmap -Pn -p 22,80,443,5000,7000 192.168.128.1   # expect closed / open (5000, 7000 open)
```

## B-1: block
T1:
```bash
sudo venv/bin/python -m response.enforcer --enforce --ip 192.168.128.2 --ttl 600 --iface en0
```
Enter the sudo password and type `yes`. The enforcer runs as root, so cleanup still works if the
terminal is closed. At start it first clears leftovers of any earlier run that died without cleanup,
logged as `stale_cleanup`. Wait for `BLOCKED 192.168.128.2 until ...`.

T2:
```bash
sudo pfctl -a com.apple/guardian -s rules                     # 2 "block drop" rules
sudo pfctl -a com.apple/guardian -t guardian_block -T show    # 192.168.128.2
curl -sI https://www.google.com | head -1                     # B-3 "during"
```
VM: run the same `nmap` command.

**B-1 passes if** all 5 ports are reported `filtered`.

## B-2: unblock
T1: press **Ctrl+C** (not Cmd+C, and do not close the tab) and wait for `cleanup done`. VM: run the same `nmap` command.

**B-2 passes if** the port states equal the baseline (5000 and 7000 open, the others closed).

## B-3: Mac internet throughout
T2: `curl -sI https://www.google.com | head -1` once more ("after").

**B-3 passes if** before, during and after all print an HTTP status line (2xx or 3xx).

## B-4: clean exit
T2:
```bash
sudo pfctl -s info | head -1
sudo pfctl -s References
sudo pfctl -a com.apple/guardian -s rules
sudo pfctl -a com.apple/guardian -t guardian_block -T show
tail -20 data/live/blocks_audit.csv
```
**B-4 passes if** all of these hold:
- the status line equals the baseline (same Enabled/Disabled);
- the references equal the baseline;
- the anchor has no rules;
- the table is empty or does not exist;
- the audit log shows the add, cleanup_table, cleanup_rules and, if pf had been disabled,
  restore_pf rows.

## Optional
- **B-5, expiry:** repeat B-1 with `--ttl 60` and do not press Ctrl+C. After about 60 s you
  should see `EXPIRE` and the tool exits by itself. Then `nmap` shows the baseline states.
- **Refusals** (nothing reaches pf):
  - `--ip [hostel gateway]` gives "outside 192.168.128.0/24";
  - `--ip 192.168.128.1` gives "protected (own IP)";
  - `--ip 8.8.8.8` gives "outside".

## Optional: kill and terminal-close tests (rules set before running)
- **B-6, terminal closed:** start a block as in B-1. Close the T1 terminal tab (SIGHUP).
  - **Pass if** within 5 s T2 shows the anchor with no rules, the table empty or absent, and
    the pf status equal to the baseline.
  - The audit log then shows `signal` ("stopped by SIGHUP") followed by the cleanup rows.
- **B-7, killed run, then start-up cleanup:** start a block, then in T2 run
  `sudo pkill -9 -f response.enforcer`. SIGKILL cannot be caught, so the block stays. Next run
  `sudo venv/bin/python -m response.enforcer --cleanup`.
  - **Pass if** it reports and clears the leftover entry (`stale_cleanup` in the audit log),
    and afterwards the anchor and table are empty and the pf status equals the baseline.

## Limitation: SIGKILL, power loss, crash
- **What can stay behind:** these cannot be caught. A block then stays in pf until the
  enforcer next starts, or until `--cleanup` runs. Either one clears all leftovers first,
  including the pf token the dead run took if it had enabled pf.
- **Expiry record:** `data/live/blocks_state.json` keeps each block's expiry, so the
  clean-up can say whether a leftover had already expired.
- **After a reboot:** pf rules loaded with pfctl live only in the kernel and are gone, but
  the state file and audit log still trigger the start-up clean-up.

## If anything goes wrong
This empties only the guardian anchor:
```bash
sudo venv/bin/python -m response.enforcer --cleanup        # preferred: also logs it and releases a dead run's token
sudo pfctl -a com.apple/guardian -F rules; sudo pfctl -a com.apple/guardian -F Tables   # manual fallback
```
If the tool had enabled pf, it was holding a token. List the tokens with
`sudo pfctl -s References` and release the guardian one with `sudo pfctl -X <token>`.
