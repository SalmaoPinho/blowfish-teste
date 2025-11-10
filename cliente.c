#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "blowfish_utils.h"

#define PORT 8080
#define BUFFER_SIZE 1024

int main() {
    int sock = 0;
    struct sockaddr_in serv_addr;
    char message[BUFFER_SIZE];
    char buffer[BUFFER_SIZE] = {0};
    
    // Chave de criptografia (deve ser a mesma no servidor)
    char key[] = "MinhaChaveSecreta123";
    blf_ctx ctx;
    
    // Inicializa Blowfish
    initialize_blowfish_with_key(&ctx, key);
    printf("Cliente: Chave Blowfish inicializada\n");
    
    // Cria socket
    if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        printf("\n Erro na criação do socket \n");
        return -1;
    }
    
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(PORT);
    
    // Converte endereço IP
    if (inet_pton(AF_INET, "127.0.0.1", &serv_addr.sin_addr) <= 0) {
        printf("\nEndereço inválido / Endereço não suportado \n");
        return -1;
    }
    
    // Conecta ao servidor
    if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        printf("\nConexão falhou \n");
        return -1;
    }
    
    printf("Conectado ao servidor! Digite 'sair' para encerrar.\n");
    
    while (1) {
        printf("Digite uma mensagem: ");
        fgets(message, BUFFER_SIZE, stdin);
        
        // Remove newline
        message[strcspn(message, "\n")] = 0;
        
        // Criptografa a mensagem
        unsigned char encrypted_data[BUFFER_SIZE];
        int encrypted_len;
        encrypt_string(&ctx, message, encrypted_data, &encrypted_len);
        
        // Envia tamanho da mensagem criptografada
        send(sock, &encrypted_len, sizeof(int), 0);
        
        // Envia mensagem criptografada
        send(sock, encrypted_data, encrypted_len, 0);
        
        printf("Mensagem criptografada enviada (%d bytes)\n", encrypted_len);
        
        // Verifica se é comando de saída
        if (strcmp(message, "sair") == 0) {
            printf("Encerrando cliente...\n");
            break;
        }
        
        // Recebe resposta do servidor
        int response_len;
        int bytes_read = read(sock, &response_len, sizeof(int));
        if (bytes_read <= 0) break;
        
        unsigned char encrypted_response[BUFFER_SIZE];
        bytes_read = read(sock, encrypted_response, response_len);
        if (bytes_read <= 0) break;
        
        // Descriptografa resposta
        char decrypted_response[BUFFER_SIZE];
        decrypt_string(&ctx, encrypted_response, decrypted_response, response_len);
        
        printf("Resposta do servidor: %s\n", decrypted_response);
    }
    
    close(sock);
    printf("Cliente encerrado.\n");
    
    return 0;
}