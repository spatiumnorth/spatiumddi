-- Demo utilization history for the capacity-forecast screenshot (#43, #5623).
--
-- The "full in N d" caption needs at least 14 days of daily samples that trend
-- upward, and the only writer is a daily beat task, so a freshly seeded demo
-- has none. There is no API to write them, which is why this is SQL and not
-- part of seed_demo.py (which is HTTP only). Demo database ONLY.
--
--   docker compose exec -T postgres psql -U spatiumddi -d spatiumddi \
--     < scripts/seed_demo_history.sql
--
-- Idempotent: a subnet that already has samples is left alone.
INSERT INTO subnet_utilization_history (id, subnet_id, sampled_at, allocated_ips, total_ips)
SELECT gen_random_uuid(),
       s.id,
       now() - make_interval(days => d),
       GREATEST(0, s.allocated_ips - (d * 3) / 4),   -- ~0.75 addresses a day
       s.total_ips
FROM subnet s, generate_series(0, 29) AS d
WHERE s.name IN ('Servers', 'Office-LAN')
  AND NOT EXISTS (SELECT 1 FROM subnet_utilization_history h WHERE h.subnet_id = s.id);
