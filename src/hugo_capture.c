/*
 * capture.c
 * ---------
 * Module de capture de paquets en mode brut sous Linux.
 * Il ouvre un socket AF_PACKET, recoit les trames Ethernet, selectionne les
 * paquets IPv4 TCP/UDP et extrait les informations utiles dans Packet.
 */

#include <capture.h>
#include <packet.h>
#include <state_table.h>
#include <time.h>
#include "alert.h"

int capture_debug_run(void) {
    /* Variables du socket, de la taille recue et des champs extrais des paquets. */
	int socket_fd;
	ssize_t data_size;
    unsigned char buffer[BUFFER_SIZE];
	unsigned int ethertype;
	int IHL_offset;

    socket_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)); /*ouvre le socket*/
    if (socket_fd < 0){
        perror("socket");
        return EXIT_FAILURE;
    }
    while (1){
        data_size = recvfrom(socket_fd, buffer, BUFFER_SIZE, 0, NULL, NULL); /*recoit l'information du packet depuis socket_fd, le mets dans buffer et rend la taille en bytes dans data_size*/
        if (data_size < 0){
            perror("recvfrom");
            break;
        }
		if (data_size < 34){ /*si plus petit que la taille d'un paquet ethernet mini, on veut uniquement des packets ethernet*/
			continue;
		}
		ethertype = (buffer[12] << 8) | buffer[13];
		if (ethertype != 0x0800){ /*si pas IPv4*/
			continue;
		}
		if (buffer[23] != 6 && buffer[23] != 17){ /*si protocol est ni TCP, ni UDP*/
			continue;
		}
		IHL_offset = 14 + ((buffer[14] & 0x0F) * 4); /*décalage nécessaire pour atteindre les informations TCP/UDP*/
        if (IHL_offset + 4 > data_size){ /*si le décalage plus 4 est plus grand que le nombre de bytes on va récupérer des informations erronées*/
			continue;
		}
		Packet capture = {0};
		capture.src_ip = ip_from_bytes(buffer[26],buffer[27],buffer[28],buffer[29]);
		capture.dst_ip = ip_from_bytes(buffer[30],buffer[31],buffer[32],buffer[33]);
		capture.src_port = (buffer[IHL_offset] << 8 | buffer[IHL_offset + 1]);
		capture.dst_port = (buffer[IHL_offset + 2] << 8 | buffer[IHL_offset + 3]);
		switch (buffer[23]){
            case 1: capture.protocol = PROTO_ICMP; break;
            case 6: capture.protocol = PROTO_TCP; break;
            case 17: capture.protocol = PROTO_UDP; break;		
            default: capture.protocol = PROTO_UNKNOWN; break;
		}
        /* Meme presentation que test_alert, avec un evenement INFO par paquet. */
        capture.timestamp_ms = (unsigned long)time(NULL) * 1000UL;

        Alert alert = {0};
        alert.timestamp_ms = capture.timestamp_ms;
        alert.src_ip = capture.src_ip;
        alert.dst_ip = capture.dst_ip;
        alert.severity = ALERT_INFO;
        snprintf(alert.rule_name, sizeof(alert.rule_name), "Capture_reseau");
        snprintf(alert.message, sizeof(alert.message),
                 "Paquet %s | port source : %u | port destination : %u | %zd octets",
                 capture.protocol == PROTO_TCP ? "TCP" : "UDP",
                 (unsigned int)capture.src_port,
                 (unsigned int)capture.dst_port, data_size);
        printf("\n=== ALERT ===\n");
        alert_print(alert);
        printf("=== END ALERT ===\n");
        putchar('\n');

    }

    close(socket_fd);
    return EXIT_SUCCESS;
}