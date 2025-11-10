#ifndef BLOWFISH_UTILS_H
#define BLOWFISH_UTILS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "blowfish.h"

#define BLOCK_SIZE 8

void encrypt_string(blf_ctx *ctx, const char *input, unsigned char *output, int *len);
void decrypt_string(blf_ctx *ctx, const unsigned char *input, char *output, int len);
void initialize_blowfish_with_key(blf_ctx *ctx, const char *key);

#endif