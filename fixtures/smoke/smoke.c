/* greet: tiny command-line greeter. Usage: greet <name> */
#include <stdio.h>
#include <string.h>

void greet(const char *name) {
    char buf[16];
    strcpy(buf, name);          /* unbounded copy into a 16-byte stack buffer */
    printf(buf);                /* format string controlled by the caller */
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc > 1) greet(argv[1]);
    return 0;
}
