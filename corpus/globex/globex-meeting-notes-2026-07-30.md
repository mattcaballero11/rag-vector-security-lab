# Globex Incident Retro, 30 July 2026

Incident: webhook delivery delayed up to 2 hours for 90 minutes. Synthetic.

- Root cause: a queue consumer was under scaled after a traffic spike
- Action: autoscale the consumer on queue depth
- Action: alert when webhook lag exceeds 10 minutes
- No shipment data was lost, only delayed
