# Sistema Cliente-Servidor com Criptografia Blowfish

## Descrição
Este projeto implementa um sistema de comunicação cliente-servidor usando sockets em C com criptografia Blowfish para proteger as mensagens trocadas entre as aplicações.

## Funcionalidades
- Comunicação via sockets TCP
- Criptografia/descriptografia Blowfish
- Troca segura de mensagens entre cliente e servidor
- Interface de linha de comando simples

## Estrutura do Projeto
projeto_ipc/
├── blowfish.h # Cabeçalho do Blowfish
├── blowfish.c # Implementação do Blowfish
├── bf_tab.h # Tabelas P-box e S-box do Blowfish
├── blowfish_utils.h # Utilitários de criptografia
├── blowfish_utils.c # Implementação dos utilitários
├── server.c # Aplicação servidor
├── client.c # Aplicação cliente
├── Makefile # Script de compilação
└── README.md # Este arquivo
## Compilação
Para compilar o projeto, execute:
```bash
make
```

## Executar
1) No terminal 1:
   ./server
2) No terminal 2:
   ./client "Olá professor"

## Observações
- Uso didático. Não usar em produção (chaves fixas; IV aleatório mas não autenticado; sem verificação de integridade).
- Implementa padding PKCS#5 para múltiplos de 8 bytes (Blowfish).