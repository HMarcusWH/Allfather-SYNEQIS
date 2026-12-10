# Finite software queue assessment

This local R02-ALIFE profile compares a deterministic software queue with
independently held synthetic observations. It uses an integer arrival
schedule, initial queue length, queue limit and per-tick service capacity.
The verifier takes an exact finite interval, simulates admitted work,
discarded overflow and remaining work, and stops at the stated horizon.
This operation only reads data and produces a report.

```sh
syneqis-software-queue MODEL MODEL_SHA256 OBSERVATION OBSERVATION_SHA256
```

The report keeps the exact model and observation pins, scope, subject,
interval and assumptions. A matching replay requires a complete tick
sequence, an explicit complete intervention log, and agreement with
every simulated observation. Changed tenant, subject, interval or model
commitment yields a hold. Observed manual removal, a missing intervention log,
or an unexplained difference also yields a hold.

The published fixture and its literal trace are in `examples/`.
The result applies to this finite software model under the supplied
observation and intervention assumptions. The checker cannot authenticate the
custodian or establish that a declared complete log observed a real system.
R00 evidence qualification and independent admissibility remain with the
receiving authority.
