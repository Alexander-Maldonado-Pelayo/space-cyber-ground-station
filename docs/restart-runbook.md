# Restart runbook

Use this every time you start or restart a session. **Only one flatsat can run
at a time** — Docker and `python3` both need UDP 5006 on the Pi, and the
console needs UDP 5005 on the laptop.

| Thing | Value (example lab) |
|---|---|
| Pi | `sat@10.0.0.104`, folder `~/flatsat/` |
| Laptop | `10.0.0.38`, folder with `ground/ground_station.py` |
| Telemetry (Pi → laptop) | UDP 5005 |
| Commands (laptop → Pi) | UDP 5006 |

## Quick start

**Pi:**
```bash
cd ~/flatsat
sudo docker ps                  # is "flatsat" listed and "Up"?
```
- Not listed → `sudo docker ps -a`
  - Shows "Exited" → `sudo docker start flatsat`
  - Not there at all → build + run (step 3, Option B)
- Confirm telemetry: `sudo docker logs --tail 20 flatsat`

**Laptop:**
```powershell
python ground/ground_station.py 10.0.0.104
```
Expect `*** AOS ***`, then at `gs>`: `noop` → `ACK ... ACCEPTED`.

---

## 1. Copy the latest code to the Pi (only after a code change)

```powershell
scp flatsat/flatsat_v3.py flatsat/Dockerfile sat@10.0.0.104:~/flatsat/
```

## 2. Pi — check what is holding UDP 5006

```bash
sudo docker ps
sudo ss -ulpn | grep 5006
```

| `ss` shows | What it is | How to stop it |
|---|---|---|
| nothing | Port is free | Go to step 3 |
| `"python"` | The **Docker container** | `sudo docker stop flatsat` (don't `kill` it — the restart policy brings it back) |
| `"python3"` | A **terminal copy** of `flatsat_v3.py` | Ctrl+C in that terminal, or `sudo kill <pid>` |

## 3. Pi — start the flatsat (pick ONE)

**Option A: python3** (best while changing code)
```bash
cd ~/flatsat
python3 flatsat_v3.py 10.0.0.38          # add --pass 60,30 to simulate passes
```

**Option B: Docker** (best for running in the background)
```bash
cd ~/flatsat
sudo docker rm -f flatsat
sudo docker build -t flatsat:v3 .
sudo docker run -d --name flatsat --network host --restart unless-stopped flatsat:v3 10.0.0.38
sudo docker logs -f --since 1m flatsat
```

You should see:
```text
[flatsat] flight software boot (Phase 3)
[flatsat] listening for telecommands on UDP 5006
[flatsat] downlinking to 10.0.0.38:5005
```
`OSError: [Errno 98] Address already in use` → go back to step 2.

## 4. Laptop — check UDP 5005, then start the console

```powershell
Get-NetUDPEndpoint -LocalPort 5005 | Select-Object LocalPort, OwningProcess
python ground/ground_station.py 10.0.0.104
```
`WinError 10048` → another console still holds UDP 5005.

## 5. Quick check at `gs>`

```text
gs> noop          # expect ACK ... ACCEPTED
gs> payload on    # expect ACK, then PAYLOAD OFF -> ON
gs> watch         # live dashboard, Ctrl+C to return
```
