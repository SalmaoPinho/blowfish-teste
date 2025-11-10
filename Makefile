CC = gcc
CFLAGS = -Wall -Wextra -std=c99
TARGET_CLIENT = client
TARGET_SERVER = server
SOURCES_CLIENT = client.c blowfish_utils.c blowfish.c
SOURCES_SERVER = server.c blowfish_utils.c blowfish.c

all: $(TARGET_CLIENT) $(TARGET_SERVER)

$(TARGET_CLIENT): $(SOURCES_CLIENT)
	$(CC) $(CFLAGS) -o $(TARGET_CLIENT) $(SOURCES_CLIENT)

$(TARGET_SERVER): $(SOURCES_SERVER)
	$(CC) $(CFLAGS) -o $(TARGET_SERVER) $(SOURCES_SERVER)

clean:
	rm -f $(TARGET_CLIENT) $(TARGET_SERVER)

.PHONY: all clean