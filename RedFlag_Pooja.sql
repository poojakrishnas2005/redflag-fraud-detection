-- =====================================================================
-- RedFlag — Fraud Detection Submission
-- Student: Pooja | Batch: DA-DS-1
-- =====================================================================

USE redflag;

-- =====================================================================
-- PATTERN 1 · VELOCITY FRAUD
-- A normal user makes a few payments a day. A bot can make 30 or more.
-- I count transactions for each user on each date and keep 30+.
-- =====================================================================
SELECT user_id,
       DATE(txn_time) AS attack_date,
       COUNT(*)       AS daily_txn_count
FROM transactions
GROUP BY user_id, DATE(txn_time)
HAVING COUNT(*) >= 30
ORDER BY daily_txn_count DESC, user_id;

-- My findings: 50 suspect user-days (50 different users), inside the expected 45-55.
-- Top 3: user 14556 (60 txns on 2024-05-28), 14569 (60 on 2024-04-03),
-- 14559 (59 on 2024-06-04). These three also appear in Pattern 3.

-- =====================================================================
-- PATTERN 2 · ROUND-AMOUNT CLUSTERING
-- Real bills usually have odd amounts because of tax and fees. Many exact
-- round amounts can mean money laundering. I keep users with 15 or more.
-- =====================================================================
SELECT user_id,
       COUNT(*)    AS round_txn_count,
       SUM(amount) AS round_total
FROM transactions
WHERE amount IN (100, 200, 500, 1000, 2000, 5000, 10000)
GROUP BY user_id
HAVING COUNT(*) >= 15
ORDER BY round_txn_count DESC, user_id;

-- My findings: 25 suspects (expected 25). Examples: users 14533, 14534 and 14535,
-- each with 30 round-amount payments.

-- =====================================================================
-- PATTERN 3 · CARD TESTING
-- Thieves try tiny payments to see whether a stolen card works.
-- I look for 30 or more payments under Rs 10 by one user in one day.
-- =====================================================================
SELECT user_id,
       DATE(txn_time) AS test_date,
       COUNT(*)       AS tiny_txn_count
FROM transactions
WHERE amount < 10
GROUP BY user_id, DATE(txn_time)
HAVING COUNT(*) >= 30
ORDER BY tiny_txn_count DESC, user_id;

-- My findings: 20 suspects (expected 20). Examples: user 14556 (60 tiny payments on
-- 2024-05-28) and 14569 (60 on 2024-04-03).

-- =====================================================================
-- PATTERN 4 · FAILED-THEN-SUCCEEDED (advanced version)
-- A script retries until a payment goes through. I join the table to itself
-- to match each FAILED payment with a SUCCESS of the same amount by the
-- same user within 2 minutes, and keep users with 20 or more such cases.
-- =====================================================================
SELECT f.user_id,
       COUNT(DISTINCT f.txn_id) AS failed_then_success
FROM transactions f
JOIN transactions s
  ON  s.user_id  = f.user_id
  AND s.amount   = f.amount
  AND s.status   = 'SUCCESS'
  AND s.txn_time >  f.txn_time
  AND s.txn_time <= f.txn_time + INTERVAL 2 MINUTE
WHERE f.status = 'FAILED'
GROUP BY f.user_id
HAVING COUNT(DISTINCT f.txn_id) >= 20
ORDER BY failed_then_success DESC, f.user_id;

-- My findings: 25 suspects (expected 25). Top: user 14595 (35 failed-then-success
-- cases), 14593 (34), 14576 (33).

-- =====================================================================
-- PATTERN 5 · ODD-HOUR CONCENTRATION
-- Users who do 80% or more of their payments between 2:00 and 4:59 AM,
-- with at least 30 payments so that a tiny sample does not count.
-- =====================================================================
SELECT user_id,
       COUNT(*) AS total_txns,
       SUM(CASE WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1 ELSE 0 END) AS odd_hour_txns,
       ROUND(100 * SUM(CASE WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1 ELSE 0 END)
             / COUNT(*), 1) AS odd_hour_pct
FROM transactions
GROUP BY user_id
HAVING COUNT(*) >= 30
   AND SUM(CASE WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1 ELSE 0 END) >= 0.8 * COUNT(*)
ORDER BY odd_hour_pct DESC, total_txns DESC, user_id;

-- My findings: 20 suspects (expected 20). Top: user 14606 (49 of 52 txns in odd hours,
-- 94.2%), 14609 (45 of 48), 14608 (58 of 63).

-- =====================================================================
-- PATTERN 6 · MULE ACCOUNTS (advanced version)
-- A mule receives money and quickly sends it on. For every CREDIT I check
-- whether a DEBIT of at least 70% of it happens within 30 minutes.
-- I keep users with 5 or more such cases.
-- =====================================================================
SELECT c.user_id,
       COUNT(*) AS quick_pass_count
FROM transactions c
WHERE c.txn_type = 'CREDIT'
  AND EXISTS (
        SELECT 1
        FROM transactions d
        WHERE d.user_id  = c.user_id
          AND d.txn_type = 'DEBIT'
          AND d.txn_time >  c.txn_time
          AND d.txn_time <= c.txn_time + INTERVAL 30 MINUTE
          AND d.amount   >= 0.7 * c.amount
      )
GROUP BY c.user_id
HAVING COUNT(*) >= 5
ORDER BY quick_pass_count DESC, c.user_id;

-- My findings: 30 suspects (expected 30). Examples: users 14630, 14637 and 14640,
-- each with 15 quick money-in, money-out cases.

-- =====================================================================
-- PATTERN 7 · REFUND ABUSE
-- Users with 20 or more transactions where more than 40% are refunds.
-- =====================================================================
SELECT user_id,
       COUNT(*) AS total_txns,
       SUM(CASE WHEN txn_type = 'REFUND' THEN 1 ELSE 0 END) AS refund_txns,
       ROUND(100 * SUM(CASE WHEN txn_type = 'REFUND' THEN 1 ELSE 0 END)
             / COUNT(*), 1) AS refund_pct
FROM transactions
GROUP BY user_id
HAVING COUNT(*) >= 20
   AND SUM(CASE WHEN txn_type = 'REFUND' THEN 1 ELSE 0 END) > 0.4 * COUNT(*)
ORDER BY refund_pct DESC, user_id;

-- My findings: 24 suspects (expected 24-25). Top: user 14662 (25 of 39 are refunds,
-- 64.1%), 14670 (32 of 50).

-- =====================================================================
-- PATTERN 8 · MERCHANT COLLUSION
-- Merchants where just 5 users bring more than 60% of the money.
-- Step 1: total paid by each user to each merchant.
-- Step 2: number the users of each merchant from biggest to smallest.
-- Step 3: compare the top 5 total with the merchant total.
-- =====================================================================
WITH user_totals AS (
    SELECT merchant_id, user_id, SUM(amount) AS user_total
    FROM transactions
    GROUP BY merchant_id, user_id
),
ranked AS (
    SELECT merchant_id, user_id, user_total,
           ROW_NUMBER() OVER (PARTITION BY merchant_id
                              ORDER BY user_total DESC) AS user_rank
    FROM user_totals
)
SELECT merchant_id,
       SUM(CASE WHEN user_rank <= 5 THEN user_total ELSE 0 END) AS top5_total,
       SUM(user_total) AS merchant_total,
       ROUND(100 * SUM(CASE WHEN user_rank <= 5 THEN user_total ELSE 0 END)
             / SUM(user_total), 1) AS top5_pct
FROM ranked
GROUP BY merchant_id
HAVING SUM(CASE WHEN user_rank <= 5 THEN user_total ELSE 0 END) > 0.6 * SUM(user_total)
ORDER BY top5_pct DESC, merchant_id;

-- My findings: 15 merchants (expected 15, IDs 1-15). Example: merchant 8 gets 99.9% of
-- its money from only 5 users (about Rs 16.1 lakh).

-- =====================================================================
-- PATTERN 9 · JUST-UNDER-THRESHOLD (STRUCTURING)
-- Extra KYC checks start at Rs 10,000, so fraudsters pay exactly Rs 9,999.
-- =====================================================================
SELECT user_id,
       COUNT(*)    AS txns_at_9999,
       SUM(amount) AS total_moved
FROM transactions
WHERE amount = 9999.00
GROUP BY user_id
HAVING COUNT(*) >= 10
ORDER BY txns_at_9999 DESC, user_id;

-- My findings: 20 suspects (expected 20). Top: users 14680 and 14690 (25 payments each,
-- Rs 2,49,975), then 14693 (22).

-- =====================================================================
-- PATTERN 10 · DORMANT-THEN-ACTIVE
-- An account silent for 90+ days that suddenly gets busy may be stolen.
-- LAG() fetches the previous transaction time, so I can measure the gap.
-- Then I count the transactions from the comeback date onwards (15+).
-- =====================================================================
WITH gaps AS (
    SELECT user_id, txn_time,
           LAG(txn_time) OVER (PARTITION BY user_id ORDER BY txn_time) AS prev_time
    FROM transactions
),
comeback AS (
    SELECT user_id,
           MIN(txn_time) AS comeback_time,
           MAX(TIMESTAMPDIFF(DAY, prev_time, txn_time)) AS longest_gap_days
    FROM gaps
    WHERE TIMESTAMPDIFF(DAY, prev_time, txn_time) >= 90
    GROUP BY user_id
)
SELECT c.user_id,
       c.longest_gap_days,
       c.comeback_time,
       COUNT(*) AS txns_after_gap
FROM comeback c
JOIN transactions t
  ON  t.user_id  = c.user_id
  AND t.txn_time >= c.comeback_time
GROUP BY c.user_id, c.longest_gap_days, c.comeback_time
HAVING COUNT(*) >= 15
ORDER BY txns_after_gap DESC, c.user_id;

-- My findings: 26 suspects (expected 25-27). Examples: user 14701 (135-day gap, then 28
-- txns), 14708 (165-day gap, then 28). User 14526 has the most after its
-- gap (55).

-- =====================================================================
-- PATTERN 11 · VELOCITY SPIKE
-- Users whose busiest month (20+ transactions) is at least 5 times their
-- usual month. "Usual" = average of their OTHER active months, so the spike
-- does not inflate its own baseline. I need 3+ active months, because one
-- or two months is not enough history to say what is usual.
-- =====================================================================
WITH monthly AS (
    SELECT user_id,
           DATE_FORMAT(txn_time, '%Y-%m') AS txn_month,
           COUNT(*) AS month_count
    FROM transactions
    GROUP BY user_id, DATE_FORMAT(txn_time, '%Y-%m')
),
summary AS (
    SELECT user_id,
           COUNT(*)         AS active_months,
           MAX(month_count) AS peak_count,
           SUM(month_count) AS total_count
    FROM monthly
    GROUP BY user_id
)
SELECT user_id,
       active_months,
       peak_count,
       ROUND((total_count - peak_count) / (active_months - 1), 1) AS usual_month_avg,
       ROUND(peak_count / ((total_count - peak_count) / (active_months - 1)), 1) AS spike_ratio
FROM summary
WHERE active_months >= 3
  AND peak_count >= 20
  AND peak_count >= 5 * (total_count - peak_count) / (active_months - 1)
ORDER BY spike_ratio DESC, user_id;

-- My findings: 49 suspects, slightly ABOVE the expected 35-45. Examples: user 14520
-- (52 txns in the busiest month, usually 1), 14511 (46, usually 1).
-- All of users 14721-14740 (quiet, then one big month) are caught.
-- Why the count differs: counting all 6 months in the average gives 66
-- suspects and catches only 4 of those 20 users. Averaging only active
-- months, including the spike, gives just 3. I chose the rule above after
-- comparing these results.

-- =====================================================================
-- PATTERN 12 · GEOGRAPHIC IMPOSSIBILITY
-- The same user in two different cities within 60 minutes. LAG() puts the
-- previous city and time next to each transaction. One row per user.
-- =====================================================================
WITH moves AS (
    SELECT user_id, city, txn_time,
           LAG(city)     OVER (PARTITION BY user_id ORDER BY txn_time) AS prev_city,
           LAG(txn_time) OVER (PARTITION BY user_id ORDER BY txn_time) AS prev_time
    FROM transactions
)
SELECT user_id,
       COUNT(*)      AS impossible_jumps,
       MIN(txn_time) AS first_seen,
       MIN(TIMESTAMPDIFF(MINUTE, prev_time, txn_time)) AS fastest_jump_minutes
FROM moves
WHERE city <> prev_city
  AND TIMESTAMPDIFF(MINUTE, prev_time, txn_time) <= 60
GROUP BY user_id
ORDER BY impossible_jumps DESC, user_id;

-- My findings: 15 users (expected 15). Top: user 14755 (8 impossible city jumps),
-- 14743 (7), 14746 (7). One user changed city in only 16 minutes.
