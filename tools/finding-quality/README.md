# finding-quality

Offline analyzer for agent run documents. Reports severity distribution and clustering ratios
per agent, so a change to a scanner's grouping or severity can be measured rather than guessed.

Read-only. No Bedrock, no writes.

## Usage

    python3 finding_quality.py --dir ./corpus
    python3 finding_quality.py --bucket <findings-bucket> --profile <aws-profile>

## Reading the output

- `%crit` is the share of findings graded critical. A number near 100 usually means a scanner is
  sampling the top of a severity-sorted list rather than measuring the whole population.
- `rows/res` is finding rows divided by distinct resources named. A high ratio means the
  reporting unit is finer than the remediation unit, so one fix is rendered as many rows.
- `capnotes` counts findings tagged `truncated` or `reconciliation`, which are the agents'
  own disclosures that a run did not see everything.

By default only the most recent run per agent and region is counted, because agents run weekly
and counting every stored run multiplies each finding by the number of weeks retained. Pass
`--all-runs` for the raw view.
