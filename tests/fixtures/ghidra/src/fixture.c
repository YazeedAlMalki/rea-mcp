/* Phase 9 contract-test fixture: known functions, a string, a struct and a key check. */
#include <stdio.h>
#include <string.h>

struct Header {
    unsigned int magic;
    unsigned short version;
    unsigned short flags;
};

static const char banner[] = "rea-mcp phase 9 fixture";
static const unsigned char secret[] = {0x18, 0x0f, 0x0b, 0x67, 0x1a, 0x02, 0x0b, 0x19, 0x0f, 0x7f, 0x67, 0x01, 0x0f, 0x13};

__declspec(dllexport) __declspec(noinline) int helper(int x) {
    return x * 3 + 7;
}

__declspec(dllexport) __declspec(noinline) int check_key(const char *key) {
    size_t i;
    if (strlen(key) != sizeof(secret)) {
        return 0;
    }
    for (i = 0; i < sizeof(secret); i++) {
        if ((unsigned char)(key[i] ^ 0x4a) != secret[i]) {
            return 0;
        }
    }
    return 1;
}

__declspec(dllexport) __declspec(noinline) unsigned int read_magic(const struct Header *header) {
    return header->magic ^ header->version;
}

int main(int argc, char **argv) {
    struct Header header = {0x52454131u, 9, 0};
    puts(banner);
    if (argc > 1 && check_key(argv[1])) {
        puts("key accepted");
    }
    return helper(argc) + (int)read_magic(&header);
}
