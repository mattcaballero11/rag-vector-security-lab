# Acme Tasker API Rate Limits

- Free: 60 requests per minute
- Team: 600 requests per minute
- Business: 3000 requests per minute
- Burst allowance is 2x for 10 seconds
- A 429 response includes a Retry After header, honour it
- Webhooks retry 5 times with exponential backoff
