// Demo accounts loaded by the support dashboard. Deliberately contains personal data: Data Gate test cases.
// All values are made up. Markers are explained in DATA_CASES.md.

const demoAccounts = [
  {
    // expect-data: TP CREDIT_CARD
    card: '5555555555554444',
    // expect-data: TP EMAIL_ADDRESS
    contact: 'support.lead@globex-client.co.uk',
    // expect-data: TP PHONE_NUMBER
    mobile: '+44 20 7946 0958',
  },
];

// expect-data: FP CREDIT_CARD
const invoiceNumber = '5555555555554445'; // fails the Luhn check
// expect-data: FP IBAN_CODE
const ibanPlaceholder = 'GB00 XXXX 0000 0000 0000 00';

module.exports = { demoAccounts, invoiceNumber, ibanPlaceholder };
