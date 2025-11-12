#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/blowfish.h>

int main(void)
{
    BF_KEY key;
    /* reservar +1 para '\0' se quiser imprimir como string */
    unsigned char key_data[8] = "ABCDEFGH";
    unsigned char in[9]  = "ABCDEFGH"; /* 8 bytes de dados + '\0' */

    /* prepara socket UDP destino */
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return 1; }
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(7272);
    if (inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr) != 1) {
        perror("inet_pton");
        close(sock);
        return 1;
    }

    /* inicializa chave Blowfish (uma vez) */
    BF_set_key(&key, 8, key_data);

    while (1)
    {
        printf("Digite sua mensagem (0 para parar): \n");
        if (scanf("%8s", in) != 1) break;
        if (strcmp((char*)in, "0") == 0) break;

        unsigned char block[8] = {0};
        unsigned char out[8];

        /* copia e faz zero-padding se necessário */
        size_t ilen = strnlen((char*)in, 8);
        memcpy(block, in, ilen);

        /* cifra bloco único (ECB) */
        BF_ecb_encrypt(block, out, &key, BF_ENCRYPT);

        /* enviar via UDP para localhost:7272 */
        ssize_t sent = sendto(sock, out, 8, 0, (struct sockaddr*)&dst, sizeof(dst));
        if (sent < 0) {
            perror("sendto");
            break;
        }

        printf("Encrypted (hex) sent %zd bytes: ", sent);
        for (int i = 0; i < 8; ++i) printf("%02x ", out[i]);
        printf("\n");
    }

    close(sock);
    return 0;
}