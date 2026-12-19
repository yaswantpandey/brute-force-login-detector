# Brute-Force Login Detector

Find repeated failed sign-ins and flag successful logins that follow a burst of failures.

## Quick start

Use Python 3.12 or later. This project uses only the Python standard library. These examples use the Windows Python launcher. On Linux and macOS, replace `py` with `python3`.

```powershell
git clone https://github.com/yaswantpandey/brute-force-login-detector.git
cd brute-force-login-detector
py main.py
py main.py logins.csv --threshold 5 --seconds 300
```

The seven entries in [logins.csv](logins.csv) produce `failure_burst` and `success_after_burst` alerts. Compare results after reducing the window to 10 seconds. Events are sorted by time, then grouped by username and source IP.

## Working with the results

Supply `timestamp,user,ip,result` with timezone-aware ISO 8601 timestamps and `success` or `failure`. A success resets the matching window. This is an offline log detector. Investigate flagged activity before drawing conclusions.

## Tests

Run the tests from the repository root.

```powershell
py -B -m unittest discover -v
```
