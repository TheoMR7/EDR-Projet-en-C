/*
 * capture.c
 * ---------
 * Module de capture reseau bas niveau sous Linux (AF_PACKET / SOCK_RAW).
 * Ouvre un raw socket avec delai de reception (SO_RCVTIMEO) pour permettre
 * un arret propre (SIGINT ou fermeture SDL2), puis decode les trames
 * Ethernet / IPv4 / TCP-UDP dans la structure Packet.
 */

#include <errno.h>
#include <sys/time.h>
#include "capture.h"
#include "packet.h"
#include "state_table.h"

/* Affiche le contenu hexadecimal d'un tampon memoire (debug). */
void hex_dump(const unsigned char * buf, ssize_t len) {
    ssize_t i;

    if (buf == NULL || len <= 0) {
        return;
    }
    for (i = 0; i < len; ++i) {
        printf("%02x ", buf[i]);
        if ((i + 1) % 16 == 0) {
            printf("\n");
        }
    }
    printf("\n");
}

/* Ouverture d'un raw socket avec timeout court (50 ms) pour eviter un blocage infini. */
int capture_init(void) {
    int socket_fd;
    struct timeval tv;

    socket_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (socket_fd < 0) {
        perror("socket (pensez a lancer avec sudo)");
        return -1;
    }

    tv.tv_sec = 0;
    tv.tv_usec = 50000; /* 50 millisecondes */
    if (setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        perror("setsockopt SO_RCVTIMEO");
    }

    return socket_fd;
}

/* Fermeture propre du descripteur de socket. */
void capture_close(int socket_fd) {
    if (socket_fd >= 0) {
        close(socket_fd);
    }
}

/* Capture un paquet reseau et remplit la structure Packet. Renvoie 1 si valide, 0 sinon. */
int capture_paquet(int socket_fd, Packet * pkt) {
    Packet capture;
    unsigned char buffer[BUFFER_SIZE];
    ssize_t data_size;
    int ip_header_length;
    int ip_total_length;
    int transport_offset;
    int tcp_header_length;
    int payload;
    unsigned long timestamp;
    struct timeval tv;

    if (socket_fd < 0 || pkt == NULL) {
        return 0;
    }

    memset(&capture, 0, sizeof(Packet));
    data_size = recvfrom(socket_fd, buffer, BUFFER_SIZE, 0, NULL, NULL);
    if (data_size < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return 0;
        }
        perror("recvfrom");
        return 0;
    }

    gettimeofday(&tv, NULL);
    timestamp = (unsigned long)tv.tv_sec * 1000UL + (unsigned long)tv.tv_usec / 1000UL;

    /* Taille minimale Ethernet (14) + IPv4 (20) = 34 octets. */
    if (data_size < 34) {
        return 0;
    }

    /* Filtre uniquement l'EtherType IPv4 (0x0800). */
    if (((buffer[12] << 8) | buffer[13]) != 0x0800) {
        return 0;
    }

    ip_header_length = (buffer[14] & 0x0F) * 4;
    if (ip_header_length < 20) {
        return 0;
    }

    switch (buffer[23]) {
        case 1:
            capture.protocol = PROTO_ICMP;
            break;
        case 6:
            capture.protocol = PROTO_TCP;
            break;
        case 17:
            capture.protocol = PROTO_UDP;
            break;
        default:
            capture.protocol = PROTO_UNKNOWN;
            break;
    }

    if (capture.protocol != PROTO_TCP && capture.protocol != PROTO_UDP) {
        return 0;
    }

    ip_total_length = (buffer[16] << 8) | buffer[17];
    if (ip_total_length + ETH_HLEN > data_size) {
        return 0;
    }

    transport_offset = ETH_HLEN + ip_header_length;
    if (capture.protocol == PROTO_TCP) {
        if (transport_offset + 20 > data_size) {
            return 0;
        }
        tcp_header_length = (buffer[transport_offset + 12] >> 4) * 4;
        if (tcp_header_length < 20) {
            return 0;
        }
        if (transport_offset + tcp_header_length > data_size) {
            return 0;
        }
        capture.tcp_flags = buffer[transport_offset + 13];
        payload = ip_total_length - ip_header_length - tcp_header_length;
    } else {
        if (transport_offset + 8 > data_size) {
            return 0;
        }
        payload = ip_total_length - ip_header_length - 8;
    }

    if (payload < 0) {
        return 0;
    }

    capture.payload_size = payload;
    capture.src_ip       = ip_from_bytes(buffer[26], buffer[27], buffer[28], buffer[29]);
    capture.dst_ip       = ip_from_bytes(buffer[30], buffer[31], buffer[32], buffer[33]);
    capture.src_port     = (unsigned short)((buffer[transport_offset] << 8) | buffer[transport_offset + 1]);
    capture.dst_port     = (unsigned short)((buffer[transport_offset + 2] << 8) | buffer[transport_offset + 3]);
    capture.timestamp_ms = timestamp;

    *pkt = capture;
    return 1;
}