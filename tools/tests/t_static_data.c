// A statically linked program whose data holds words that read as "b" or "bl" to the gap after a
// segment (tools/tests/branchdata.py puts them there after the link): when the hook prepares the
// program, nothing of its data may change. The first repair of the sites of a lost patch took
// every such word for a system-call site and made it a "svc #0": agy's Go type tables lost 83
// words that way, and it died in protobuf's descriptor database. Built with gcc -static.
#include <stdint.h>
#include <stdio.h>
#define T_SD_WORDS 2048
#define T_SD_MAGIC 0x74444e33u // what branchdata.py looks for
// volatile: the sum is made at run time, from the file as the hook left it
volatile const uint32_t t_sd[T_SD_WORDS] = {T_SD_MAGIC, 0, 0};
int main(void) {
    uint32_t sum = 0;
    for (int i = 2; i < T_SD_WORDS; i++) sum += t_sd[i];
    if (t_sd[0] != T_SD_MAGIC) printf("FAIL static-data-branches: the data array is not in the program\n");
    else if (t_sd[1] == 0) printf("FAIL static-data-branches: branchdata.py did not fill the data\n");
    else if (sum != t_sd[1])
        printf("FAIL static-data-branches: the data sums to %u, not to the %u it had: words of it were changed\n", sum, t_sd[1]);
    else printf("PASS static-data-branches: %d words of the data read as branches into a gap, and are as they were\n", T_SD_WORDS - 2);
    return 0;
}
