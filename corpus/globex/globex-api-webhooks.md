# Globex Freight Webhooks

- Events: label.created, shipment.in_transit, shipment.delivered,
  shipment.exception
- Delivery: POST with an HMAC signature header
- Retries: 6 attempts over 24 hours
- A 2xx response is required to acknowledge
- Rotate the signing secret from the dashboard, old secret valid for 24 hours
