# RedFlag: The Fraud Files

Fraud detection using only SQL on about 2,00,000 simulated payment transactions (January to June 2024). Each query looks for one fraud pattern.

## Patterns detected
1. Velocity fraud
2. Round-amount clustering
3. Card testing
4. Failed-then-succeeded payments
5. Odd-hour activity
6. Mule accounts
7. Refund abuse
8. Merchant collusion
9. Just-under-threshold payments
10. Dormant-then-active accounts
11. Velocity spike
12. Geographic impossibility

## Tech stack
MySQL-style SQL (tested on MariaDB)

## Files
- `RedFlag_Pooja.sql`: the queries and findings
- `RedFlag_Pooja.pdf`: the same content as a PDF

The dataset is not included because of its size.
