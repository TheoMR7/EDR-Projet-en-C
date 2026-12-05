#ifndef CAPTURE_H
#define CAPTURE_H

#include "packet.h"

int		capture_init(void);
void 	capture_close(int socket_fd);
int 	capture_paquet(int socket_fd, Packet * pkt);
/*void hex_dump(const unsigned char * buf, ssize_t len);*/

#endif