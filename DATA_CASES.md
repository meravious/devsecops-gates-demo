# Data test cases

The Data Gate scans only the 5 data types in `.github/data-gate.json` with Presidio. Each case is a line in the
code with a marker comment; a comment-only marker line applies to the next line. All values are made up.

- `expect-data: TP <TYPE>`: personal or regulated data. The report must list it as that type at WARNING.
- `expect-data: FP <TYPE>`: looks like that type but is not. It passes when Presidio drops it (a failed checksum
  or an impossible number) or scores it below the type's threshold (INFO: report only). It fails at WARNING.
- `expect-data: GAP <TYPE>`: personal data of a type the gate does not scan. Kept so the report shows what it
  misses.

The Data Gate checks every case on each run; the result is in the run properties (`testCases`) of
`data-gate.sarif` in the `data-reports` artifact. *Score* and *Tier* below are from a local run with the pinned
versions.

## Data types and thresholds

| Data type | WARNING at | Presidio recognizer | Check |
|---|---|---|---|
| `CREDIT_CARD` | 1.00 | `CreditCardRecognizer` | Luhn checksum |
| `IBAN_CODE` | 1.00 | `IbanRecognizer` | IBAN check digits (mod 97) |
| `US_SSN` | 0.85 | `UsSsnRecognizer` | issued number range, plus an SSN word on the line |
| `EMAIL_ADDRESS` | 1.00 | `EmailRecognizer` | real top-level domain |
| `PHONE_NUMBER` | 0.75 | `PhoneRecognizer` | valid number for its region, plus a phone word on the line |

## `CREDIT_CARD`

| Expected | Case | Why | Score | Tier |
|---|---|---|---|---|
| TP | `app/customers.py:15` | Visa number, passes Luhn | 1.00 | WARNING |
| TP | `web/seed.js:7` | Mastercard number, passes Luhn | 1.00 | WARNING |
| FP | `app/customers.py:31` | order reference, 16 digits, fails Luhn | — | not reported |
| FP | `app/customers.py:33` | tracking ID, 16 digits, fails Luhn | — | not reported |
| FP | `web/seed.js:16` | invoice number, fails Luhn | — | not reported |

## `IBAN_CODE`

| Expected | Case | Why | Score | Tier |
|---|---|---|---|---|
| TP | `app/customers.py:17` | UK IBAN, valid check digits | 1.00 | WARNING |
| FP | `app/customers.py:35` | same IBAN with a typo, wrong check digits | — | not reported |
| FP | `web/seed.js:18` | placeholder | — | not reported |

## `US_SSN`

| Expected | Case | Why | Score | Tier |
|---|---|---|---|---|
| TP | `app/customers.py:19` | SSN with `ssn` on the line | 0.85 | WARNING |
| FP | `app/customers.py:37` | area 000 is never issued | — | not reported |
| FP | `app/customers.py:39` | same shape, nothing on the line says it is an SSN | 0.50 | INFO |

## `EMAIL_ADDRESS`

| Expected | Case | Why | Score | Tier |
|---|---|---|---|---|
| TP | `app/customers.py:21` | customer address | 1.00 | WARNING |
| TP | `web/seed.js:9` | customer address | 1.00 | WARNING |
| FP | `app/customers.py:41` | local mailbox, no domain | — | not reported |

## `PHONE_NUMBER`

| Expected | Case | Why | Score | Tier |
|---|---|---|---|---|
| TP | `app/customers.py:23` | US number with `phone` on the line | 0.75 | WARNING |
| TP | `web/seed.js:11` | UK number with `mobile` on the line | 0.75 | WARNING |
| FP | `app/customers.py:43` | version string | — | not reported |
| FP | `app/customers.py:45` | bank routing code, 9 digits, no phone word on the line | 0.40 | INFO |

The phone word is a plain word match: the same routing code in a variable named `ROUTING_NUMBER` scores 0.75
(WARNING), because `number` is one of the phone words.

## Known gaps (types the gate does not scan)

| Expected | Case | Why | Score | Tier |
|---|---|---|---|---|
| GAP | `app/customers.py:13` | `PERSON`: a customer's name | — | not reported |
| GAP | `app/customers.py:25` | `LOCATION`: a street address | — | not reported |
