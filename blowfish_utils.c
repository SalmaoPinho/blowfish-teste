#include "blowfish_utils.h"

void initialize_blowfish_with_key(blf_ctx *ctx, const char *key) {
    blf_key(ctx, (unsigned char*)key, strlen(key));
}

void encrypt_string(blf_ctx *ctx, const char *input, unsigned char *output, int *len) {
    int input_len = strlen(input);
    int padded_len = ((input_len + BLOCK_SIZE - 1) / BLOCK_SIZE) * BLOCK_SIZE;
    
    // Preenche com zeros se necessário
    unsigned char *padded_input = (unsigned char*)malloc(padded_len);
    memcpy(padded_input, input, input_len);
    memset(padded_input + input_len, 0, padded_len - input_len);
    
    // Criptografa cada bloco
    for (int i = 0; i < padded_len; i += BLOCK_SIZE) {
        blf_enc(ctx, (unsigned long*)(padded_input + i), 1);
    }
    
    memcpy(output, padded_input, padded_len);
    *len = padded_len;
    free(padded_input);
}

void decrypt_string(blf_ctx *ctx, const unsigned char *input, char *output, int len) {
    unsigned char *temp = (unsigned char*)malloc(len);
    memcpy(temp, input, len);
    
    // Descriptografa cada bloco
    for (int i = 0; i < len; i += BLOCK_SIZE) {
        blf_dec(ctx, (unsigned long*)(temp + i), 1);
    }
    
    // Copia para a saída e adiciona null terminator
    memcpy(output, temp, len);
    output[len] = '\0';
    free(temp);
}