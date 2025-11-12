#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/blowfish.h>

static int recv_all(int fd, void *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t r = recv(fd, (char*)buf + off, len - off, 0);
        if (r <= 0) return -1;
        off += r;
    }
    return 0;
}

int main(void)
{
    const int port = 7272;
    int listenfd = -1, connfd = -1;
    struct sockaddr_in addr;
    BF_KEY bf_key;
    unsigned char key[] = "ABCDEFGH"; /* mesma chave do cliente */

    BF_set_key(&bf_key, sizeof(key)-1, key);

    listenfd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenfd < 0) { perror("socket"); return 1; }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);

    if (bind(listenfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(listenfd); return 1;
    }
    if (listen(listenfd, 1) < 0) { perror("listen"); close(listenfd); return 1; }

    printf("Servidor ouvindo em 0.0.0.0:%d\n", port);
    while (1) {
        connfd = accept(listenfd, NULL, NULL);
        if (connfd < 0) { perror("accept"); break; }

        /* protocolo simples: 4 bytes tamanho (network order), seguido de payload (IV[8] + ciphertext) */
        uint32_t netlen;
        if (recv_all(connfd, &netlen, sizeof(netlen)) < 0) { close(connfd); continue; }
        uint32_t payload_len = ntohl(netlen);
        if (payload_len < 8) { /* precisa pelo menos IV */ close(connfd); continue; }

        unsigned char *payload = malloc(payload_len);
        if (!payload) { close(connfd); continue; }
        if (recv_all(connfd, payload, payload_len) < 0) { free(payload); close(connfd); continue; }

        unsigned char ivec[8];
        memcpy(ivec, payload, 8);
        unsigned char *cipher = payload + 8;
        size_t cipher_len = payload_len - 8;

        /* decrypt (CBC) usando IV recebido */
        unsigned char *plain = malloc(cipher_len + 1);
        if (!plain) { free(payload); close(connfd); continue; }
        unsigned char ivec_copy[8];
        memcpy(ivec_copy, ivec, 8);
        BF_cbc_encrypt(cipher, plain, (long)cipher_len, &bf_key, ivec_copy, BF_DECRYPT);

        /* remover padding PKCS#5/7 */
        if (cipher_len == 0) {
            printf("Mensagem vazia\n");
        } else {
            unsigned char pad = plain[cipher_len - 1];
            size_t out_len = cipher_len;
            if (pad >= 1 && pad <= 8) {
                int ok = 1;
                for (size_t i = 0; i < pad; ++i) {
                    if (plain[cipher_len - 1 - i] != pad) { ok = 0; break; }
                }
                if (ok) out_len = cipher_len - pad;
            }
            plain[out_len] = '\0';
            printf("Recebido (decriptado): %s\n", plain);
        }

        free(plain);
        free(payload);
        close(connfd);
    }

    close(listenfd);
    return 0;
}