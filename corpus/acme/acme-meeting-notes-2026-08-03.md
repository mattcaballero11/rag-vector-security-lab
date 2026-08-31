# Acme Incident Retro, 3 August 2026

Incident: elevated error rate on task creation for 40 minutes. Synthetic.

- Root cause: a slow database migration held a lock
- Detection: alert fired in 4 minutes, good
- Action: migrations must run in batches with a lock timeout
- Action: add a dashboard panel for lock wait time
- No customer data was affected
