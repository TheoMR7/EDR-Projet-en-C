#ifndef CAPTURE_H
#define CAPTURE_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <sys/socket.h>
#include <time.h>
#include "packet.h"

#define BUFFER_SIZE 65536

int capture_init(void);
void capture_close(int socket_fd);
int capture_paquet(int socket_fd, Packet * pkt);
void hex_dump(const unsigned char * buf, ssize_t len);

#endif