### Fixed

- **DNS threat and appliance disk alerts say what their added numbers are (#6364).** While a tunneling, beaconing or random-domain alert stayed open, the changed numbers were added at the end as "[now: 58 / 3.2]". The message keeps the original finding and now adds, for example, "[latest reading: score 58/100 across 3 hourly window(s), 40 queries]". The appliance disk, storage and /var alerts likewise add the changed sentence instead of bare numbers.
