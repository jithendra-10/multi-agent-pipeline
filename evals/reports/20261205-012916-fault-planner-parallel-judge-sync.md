# Fault-injection report: 20261205-012916-fault-planner-parallel-judge-sync

- Config: `planner-parallel-judge` with the simulated model (`auditor/sim.py`), SQLite checkpoints (durability `sync`), seed 0
- Each trial kills the process (`os._exit`) at a random model call, resumes the thread from its checkpoint in a new process, and compares the report with an uninterrupted run

| Trials | Crashed | Resumed to completion | Same report | Extra model calls per crash (mean / max) |
|---|---|---|---|---|
| 50 | 50 | 50/50 (100%) | 50/50 (100%) | 2.00 / 4 |

Extra calls are calls made twice: requests in flight when the process died, and responses received but lost with their node. They are paid for but not in the result's cost: 100 such calls across all trials.

Call ledger: in 50/50 (100%) of the resumed trials it holds every call that was sent (finished, or in flight when the process died), so the run's real spend is known even when the result's is not.

## By crash point

| Killed during | Before / after the call | Trials | Same report |
|---|---|---|---|
| judge | after | 5 | 5 |
| judge | before | 14 | 14 |
| planner | after | 3 | 3 |
| planner | before | 5 | 5 |
| worker | after | 10 | 10 |
| worker | before | 13 | 13 |
