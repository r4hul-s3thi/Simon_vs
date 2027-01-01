# SIMON · Remediation review

This standalone demo shows what happens after an assessment. A reviewer can prioritise five fictional findings, track actions and prepare a report for the owners responsible for the fixes.

## Open the example

Download the [single HTML file](index.html) and open it in a browser. There is no server, installation, account or API key. The sample works independently of the scanner. It does not accept targets, collect evidence, read scan files or make network requests.

## Walk through a review

1. Select **High**. Two fictional items need attention, including a recovery exercise without recorded evidence.
2. Open the recovery exercise. Review the impact, owner, recommended action and evidence required for closure.
3. Change the sample status to **Verified**. The high-priority count drops by one. Reload and check that the browser retained the change.
4. Choose **Print full report**. The print view expands all five findings, even while the screen is filtered. Choose **Save as PDF** in the print dialog where supported.
5. Choose **Reset sample** to restore the original statuses.

## Share the right report

| Output | Contents | Use |
| --- | --- | --- |
| **Print full report** | All five records, including verified items | Show the full review and save it as a PDF |
| **Download open actions** | Unresolved items, owners, next actions and evidence required | Prepare a follow-up list for the sample team |

Neither export depends on the current search or filter. With the initial data, the action list contains four items. Mark R-01 verified and export again. The list now contains three items and only one high-priority item.

Run `node --test report/review.test.cjs` from the repository root to check the sample counts, closure rules and handling of invalid local data.

## How to interpret status

| Status | Reader action |
| --- | --- |
| Open | Confirm the owner and agree the next step. |
| In progress | Track the proposed change and gather supporting evidence. |
| Verified | Record that a reviewer checked the evidence. |

In this demo a status change only reflects a user selection. It cannot confirm that a real control works. All titles, organisations and records are fictional. Status choices persist under `review-desk-sample-1` in local browser storage when available.

A shared report should omit credentials, private communications, unnecessary identifiers and raw evidence. Keep supporting material in an approved location with restricted access.
