"""Microsoft Graph client with Azure AD and private key test cases. Deliberately vulnerable. Never run or deploy it.

Markers (see SECRET_CASES.md): "expect: TP <rule>" = a real secret that Gitleaks rule must catch,
"expect: FP <rule>" = looks like that rule's target but is not a secret, "expect: GAP" = a real secret
none of the 7 Gitleaks rules catches. All values are fake.
"""
import msal
import requests

TENANT_ID = "8f4c2b9e-1d3a-4c6b-9e7f-2a5d8c1b3e4f"
CLIENT_ID = "3b7e9a12-5c4d-4f8e-b1a2-6d9c0e7f5a3b"
AZURE_CLIENT_SECRET = "Prm5Q~Vqf92C8Ir7Faiy0fpz1an9kGDhC5tDdJ5b"  # expect: TP azure-ad-client-secret
AZURE_CLIENT_SECRET_TEMPLATE = "abc0Q~REPLACE_WITH_SECRET_FROM_KEYVAULT"  # expect: FP azure-ad-client-secret (placeholder)
AZURE_SECRET_FILLER = "aaa1Q~aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"  # expect: FP azure-ad-client-secret (low-entropy filler)

# Certificate credential with the private key in the code
# expect: TP private-key
CERT_PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
ob9Lc6wUa2Zp3owU+95NEcVEXsfJrVwBHGFscwfiP7a9+uH0FopQnH7LaLTxEiz0
ou//KH3SPzz3hx78JRL7QS6zAUJOafWckFVm7GScvJ/KZjldNNH75rOjQqxA2s9B
zgRk/y0RK4p4g4C/Zzi8Q5QPA0+TMc4zkSXRlPj8LvnGxnu9ZaAMIIksPP5mF1OR
axwK7NZyFlagRV+RLNz/8BPkwBsFn9B7mEh//oqIFFU55Q0dEvTa7I5/SEm8vB1B
ByYj9m+HTCyJG/8L3PLyxF4T+7OOPjfwQHUBsiIxB3rmp9xir8NHD1KXl3hz/0Jg
grw4RkUYbjky/X5X89SIttP7/xqMcsQX3PX/FgY4+1c2NlnAsalLddkyPwi5PJlu
-----END RSA PRIVATE KEY-----"""
PEM_TEMPLATE = "-----BEGIN PRIVATE KEY-----\nREPLACE_ME\n-----END PRIVATE KEY-----"  # expect: FP private-key (empty template)


def graph_app():
    return msal.ConfidentialClientApplication(
        CLIENT_ID, authority="https://login.microsoftonline.com/" + TENANT_ID, client_credential=AZURE_CLIENT_SECRET)


def graph_app_with_certificate():
    return msal.ConfidentialClientApplication(
        CLIENT_ID, authority="https://login.microsoftonline.com/" + TENANT_ID,
        client_credential={"private_key": CERT_PRIVATE_KEY, "thumbprint": "C0FFEE00C0FFEE00C0FFEE00C0FFEE00C0FFEE00"})


def list_users():
    token = graph_app().acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
    return requests.get("https://graph.microsoft.com/v1.0/users",
                        headers={"Authorization": "Bearer " + token["access_token"]}).json()
