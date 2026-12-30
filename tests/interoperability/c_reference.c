/* OpenSSL 3 reference client for public byte strings. No QGenesis ABI. */
#include <stdint.h>
#include <stdio.h>
#include <openssl/evp.h>

int main(void) {
    uint8_t header[4], message[13836], digest[EVP_MAX_MD_SIZE];
    for (size_t count = 0; ; ++count) {
        size_t n = fread(header, 1, sizeof header, stdin);
        if (ferror(stdin)) return 1;
        if (n == 0 && feof(stdin)) return fflush(stdout) == 0 ? 0 : 1;
        if (n != sizeof header || count >= 241) return 2;

        uint32_t len = 0;
        for (size_t i = 0; i < sizeof header; ++i) {
            len = (len << 8) | header[i];
        }
        if (len > sizeof message) return 2;
        if (fread(message, 1, len, stdin) != len) return ferror(stdin) ? 1 : 2;

        size_t written = 0;
        if (EVP_Q_digest(NULL, "SHA3-256", NULL, message, len, digest, &written) != 1
            || written != 32 || fwrite(digest, 1, written, stdout) != written) {
            return 1;
        }
    }
}
