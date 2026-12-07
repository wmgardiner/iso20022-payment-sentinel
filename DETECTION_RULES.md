# ISO 20022 Payment Sentinel — Detection Rules

| Code | Severity | Score Delta | Description |
|---|---|---|---|
| `AML-STRUCTURING` | HIGH | +45 | Amount in structuring band just below reporting threshold |
| `WIRE-OFF-HOURS` | MEDIUM | +30 | High-value wire initiated outside standard UTC settlement hours |
| `WIRE-VELOCITY-BURST` | HIGH | +40 | Rapid-fire wires from the same debtor IBAN |
| `AML-ROUND-HIGH-VALUE` | MEDIUM | +25 | Large exact-thousand transfer heuristic |
| `FX-HIGH-VALUE` | MEDIUM | +20 | High-value non-home-currency cross-border transfer |
| `WIRE-REPLAY-001` | CRITICAL | +75 | Duplicate `EndToEndId` indicating potential message replay |
