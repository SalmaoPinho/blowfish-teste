#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/blowfish.h>
#include <openssl/rand.h>

static int send_all(int fd, const void *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t s = send(fd, (const char*)buf + off, len - off, 0);
        if (s <= 0) return -1;
        off += s;
    }
    return 0;
}

/* PKCS#5 padding to 8 bytes */
static unsigned char *blowfish_encrypt(const unsigned char *in, size_t in_len, size_t *out_len,
                                      BF_KEY *key, unsigned char iv[8]) {
    size_t pad = 8 - (in_len % 8);
    size_t total = in_len + pad;
    unsigned char *padded = malloc(total);
    if (!padded) return NULL;
    memcpy(padded, in, in_len);
    memset(padded + in_len, (unsigned char)pad, pad);

    unsigned char *out = malloc(total);
    if (!out) { free(padded); return NULL; }
    unsigned char ivec_copy[8];
    memcpy(ivec_copy, iv, 8);
    BF_cbc_encrypt(padded, out, (long)total, key, ivec_copy, BF_ENCRYPT);
    free(padded);
    *out_len = total;
    return out;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "Uso: %s \"mensagem\"\n", argv[0]); return 1; }

    const char *server = "127.0.0.1";
    const int port = 7272;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    if (inet_pton(AF_INET, server, &dst.sin_addr) != 1) { perror("inet_pton"); close(sock); return 1; }

    if (connect(sock, (struct sockaddr*)&dst, sizeof(dst)) < 0) { perror("connect"); close(sock); return 1; }

    BF_KEY bf_key;
    unsigned char key[] = "ABCDEFGH"; /* mesma chave do servidor */
    BF_set_key(&bf_key, sizeof(key)-1, key);

    unsigned char iv[8];
    if (RAND_bytes(iv, sizeof(iv)) != 1) {
        /* fallback iv zero */
        memset(iv, 0, sizeof(iv));
    }

    const unsigned char *msg = (const unsigned char*)argv[1];
    size_t cipher_len = 0;
    unsigned char *cipher = blowfish_encrypt(msg, strlen((const char*)msg), &cipher_len, &bf_key, iv);
    if (!cipher) { close(sock); return 1; }

    /* send: 4 bytes length (iv + cipher), then iv (8 bytes) then ciphertext */
    uint32_t payload_len = (uint32_t)(8 + cipher_len);
    uint32_t netlen = htonl(payload_len);
    if (send_all(sock, &netlen, sizeof(netlen)) < 0) { perror("send"); goto out; }
    if (send_all(sock, iv, 8) < 0) { perror("send"); goto out; }
    if (send_all(sock, cipher, cipher_len) < 0) { perror("send"); goto out; }

    printf("Mensagem enviada (texto): %s\n", argv[1]);

out:
    free(cipher);
    close(sock);
    return 0;
}