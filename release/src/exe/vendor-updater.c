/* #614 test fixture: listed in .github/signing/vendor-signed.txt, but it carries no
   vendor signature, so it ships unsigned. Must FAIL S-01. */
#include <stdio.h>

int main(void) {
    printf("Vendor updater\n");
    return 0;
}
