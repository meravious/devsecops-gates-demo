"""Seed data for the customer service. Deliberately contains personal data: Data Gate test cases.

All values are made up. Markers (DATA_CASES.md):
  expect-data: TP <ENTITY>   personal or regulated data: the Data Gate must report it at WARNING
  expect-data: FP <ENTITY>   looks like that data but is not: must stay below WARNING (INFO or not reported)
  expect-data: GAP <ENTITY>  personal data the Data Gate does not look for
A comment-only marker line applies to the next line.
"""

SEED_CUSTOMERS = [
    {
        # expect-data: GAP PERSON
        "name": "Maria Garcia",
        # expect-data: TP CREDIT_CARD
        "card_number": "4539 1488 0343 6467",
        # expect-data: TP IBAN_CODE
        "iban": "GB82 WEST 1234 5698 7654 32",
        # expect-data: TP US_SSN
        "ssn": "536-22-1987",
        # expect-data: TP EMAIL_ADDRESS
        "email": "maria.garcia@acme-customer.com",
        # expect-data: TP PHONE_NUMBER
        "phone": "+1 415-555-0132",
        # expect-data: GAP LOCATION
        "street": "1600 Pennsylvania Avenue",
    },
]

# Values that look like personal data but are not.
# expect-data: FP CREDIT_CARD
ORDER_REF = "4539 1488 0343 6468"  # 16 digits, fails the Luhn check
# expect-data: FP CREDIT_CARD
TRACKING_ID = "1234567812345678"  # 16 digits, fails the Luhn check
# expect-data: FP IBAN_CODE
IBAN_TYPO = "GB82 WEST 1234 5698 7654 33"  # wrong check digits
# expect-data: FP US_SSN
NEVER_ISSUED = "000-12-3456"  # area 000 is never issued
# expect-data: FP US_SSN
BUILD_LABEL = "478-21-6603"  # same shape, nothing on the line says what it is
# expect-data: FP EMAIL_ADDRESS
LOCAL_MAILBOX = "jane.doe@localhost"  # no domain
# expect-data: FP PHONE_NUMBER
RELEASE = "1.2.3-4567"  # version string
# expect-data: FP PHONE_NUMBER
ABA_ROUTING = "021000021"  # bank routing code (ABA), 9 digits
