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
    int server_fd, new_socket;
    struct sockaddr_in address;a
    int opt = 1;
    int addrlen = sizeof(address);
    char buffer[BUFFER_SIZE] = {0};
    
    // Chave de criptografia (deve ser a mesma no cliente e servidor)
    char key[] = "MinhaChaveSecreta123";
    blf_ctx ctx;
    
    // Inicializa Blowfish
    initialize_blowfish_with_key(&ctx, key);
    printf("Servidor: Chave Blowfish inicializada\n");
    
    // Cria socket
    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0) {
        perror("socket failed");
        exit(EXIT_FAILURE);
    }
    
    // Configura opções do socket
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt))) {
        perror("setsockopt");
        exit(EXIT_FAILURE);
    }
    
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);
    
    // Bind
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("bind failed");
        exit(EXIT_FAILURE);
    }
    
    // Listen
    if (listen(server_fd, 3) < 0) {
        perror("listen");
        exit(EXIT_FAILURE);
    }
    
    printf("Servidor ouvindo na porta %d...\n", PORT);
    
    // Aceita conexão
    if ((new_socket = accept(server_fd, (struct sockaddr *)&address, (socklen_t*)&addrlen)) < 0) {
        perror("accept");
        exit(EXIT_FAILURE);
    }
    
    printf("Cliente conectado!\n");
    
    while (1) {
        memset(buffer, 0, BUFFER_SIZE);
        
        // Recebe tamanho da mensagem criptografada
        int encrypted_len;
        int bytes_read = read(new_socket, &encrypted_len, sizeof(int));
        if (bytes_read <= 0) break;
        
        // Recebe mensagem criptografada
        unsigned char encrypted_data[BUFFER_SIZE];
        bytes_read = read(new_socket, encrypted_data, encrypted_len);
        if (bytes_read <= 0) break;
        
        // Descriptografa a mensagem
        char decrypted_message[BUFFER_SIZE];
        decrypt_string(&ctx, encrypted_data, decrypted_message, encrypted_len);
        
        printf("Mensagem criptografada recebida (%d bytes)\n", encrypted_len);
        printf("Mensagem descriptografada: %s\n", decrypted_message);
        
        // Verifica se é comando de saída
        if (strcmp(decrypted_message, "sair") == 0) {
            printf("Cliente solicitou saída. Encerrando...\n");
            break;
        }
        
        // Prepara resposta
        char response[BUFFER_SIZE];
        snprintf(response, BUFFER_SIZE, "Servidor recebeu: %s", decrypted_message);
        
        // Criptografa resposta
        unsigned char encrypted_response[BUFFER_SIZE];
        int response_len;
        encrypt_string(&ctx, response, encrypted_response, &response_len);
        
        // Envia tamanho e resposta criptografada
        write(new_socket, &response_len, sizeof(int));
        write(new_socket, encrypted_response, response_len);
        
        printf("Resposta enviada para o cliente\n");
    }
    
    close(new_socket);
    close(server_fd);
    printf("Servidor encerrado.\n");
    
    return 0;
}