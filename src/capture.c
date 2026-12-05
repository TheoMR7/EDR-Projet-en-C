#include "capture.h"
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <linux/if_ether.h> /*Constantes entête Ethernet*/
#include <net/ethernet.h> /*Constantes type IP*/
#include <netinet/in.h> /*Constantes protocol*/
#include "state_table.h"

#define BUFFER_SIZE		65536

#define ETH_DEC_TYPE	12

#define	IP_HDR_LEN_MASK	0x0F
#define	IP_MIN_HDR_LEN	20
#define IP_DEC_LEN_TOT	2
#define IP_DEC_FRAG		6
#define	IP_FRAG_MASK	0x1F
#define IP_DEC_PROTO	9
#define IP_DEC_SRC		12
#define	ETH_DEC_IP_SRC	(ETH_HLEN + IP_DEC_SRC)
#define IP_DEC_DST		16
#define	ETH_DEC_IP_DST	(ETH_HLEN + IP_DEC_DST)

#define	TCP_MIN_HDR_LEN	20
#define	TCP_DEC_DOFF	12 /*Data offset donne la taille en mot 32 bit de l'entête TCP*/
#define	TCP_DEC_FLAG	13
#define UDP_HDR_LEN		8
#define DEC_PORT_SRC	0
#define DEC_PORT_DST	2

#define ETH_MIN_PKT_LEN	(ETH_HLEN + IP_MIN_HDR_LEN)

/*Affiche les octets du packet en format hexadecimal et en colonne de 16 octets*/
/*void	hex_dump(const unsigned char *buf, ssize_t len){
	ssize_t i;

	if(buf == NULL || len <= 0)
		return;
	for (i = 0; i < len; i++){
		printf("%02x ", buf[i]);
		if ((i + 1) % 16 == 0) {
			printf("\n");
		}
	}
	printf("\n");
}*/

/*Ouverture d'un socket*/
int	capture_init(void){
	int socket_fd;
	struct timeval timeout = {0,100000};

	socket_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)); /*ouvre le socket*/
	if (socket_fd < 0){
		perror("socket (lancez avec sudo)");
		return (-1);
	}
	if ((setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) < 0){
		perror("setsockopt SO_RCVTIMEO");
		capture_close(socket_fd);
		return(-1);
	}
	return(socket_fd);
}

/*Fermeture d'un socket*/
void	capture_close(int socket_fd){
	if (socket_fd >= 0)
		close(socket_fd);
}

/*Capture d'un seul packet et remplissage du packet, renvoie uniquement si un paquet valable*/
int	capture_paquet(int socket_fd, Packet * pkt){
	Packet capture = {0};
	static unsigned char buffer[BUFFER_SIZE];
	ssize_t data_size;
	int ip_header_length, ip_total_length, fragment_offset, transport_offset, tcp_header_length = 0, payload;
	unsigned long timestamp;
	struct timespec ts = {0};

	data_size = recvfrom(socket_fd, buffer, BUFFER_SIZE, 0, NULL, NULL); /*recoit l'information du packet depuis socket_fd, le mets dans buffer et rend la taille en bytes dans data_size*/
	if (data_size < 0){
		if (errno == EINTR || errno == EWOULDBLOCK || errno == EAGAIN)
			return(0);
		perror("recvfrom");
		return(-1);
	}
	if (clock_gettime(CLOCK_REALTIME, &ts) < 0){
		return(0);
	}
	timestamp = (unsigned long)ts.tv_sec * 1000UL + (unsigned long)ts.tv_nsec / 1000000UL;
	if (data_size < ETH_MIN_PKT_LEN){ /*si plus petit que la taille d'un paquet ethernet mini, on veut uniquement des packets ethernet*/
		return(0);
	}
	if (((buffer[ETH_DEC_TYPE] << 8) | buffer[ETH_DEC_TYPE + 1]) != ETHERTYPE_IP){ /*si pas IPv4 0x0800*/
		return(0);
	}
	if ((buffer[ETH_HLEN] >> 4) != 4){
		return(0);
	}
	ip_header_length = ((buffer[ETH_HLEN] & IP_HDR_LEN_MASK) * 4);
	if (ip_header_length < IP_MIN_HDR_LEN){
		return(0);
	}
	switch (buffer[ETH_HLEN + IP_DEC_PROTO]){
		/*case IPPROTO_ICMP: capture.protocol = PROTO_ICMP; break;*/
		case IPPROTO_TCP: capture.protocol = PROTO_TCP; break;
		case IPPROTO_UDP: capture.protocol = PROTO_UDP; break;
		default: capture.protocol = PROTO_UNKNOWN; break;
	}
	if (capture.protocol != PROTO_TCP && capture.protocol != PROTO_UDP){ /*si protocol est ni TCP, ni UDP*/
		return(0);
	}
	ip_total_length = (buffer[ETH_HLEN + IP_DEC_LEN_TOT] << 8 | buffer[ETH_HLEN + IP_DEC_LEN_TOT + 1]);
	if (ip_total_length + ETH_HLEN > data_size){
		return(0);
	}
	fragment_offset = (((buffer[ETH_HLEN + IP_DEC_FRAG] & IP_FRAG_MASK) << 8) | buffer[ETH_HLEN + IP_DEC_FRAG + 1]);
	if (fragment_offset != 0){
		return(0);
	}
	transport_offset = ETH_HLEN + ip_header_length; /*décalage nécessaire pour atteindre les informations TCP/UDP*/
	if (capture.protocol == PROTO_TCP){
		if(transport_offset + TCP_MIN_HDR_LEN > data_size) /*Taille mini entête TCP*/
			return(0);
		tcp_header_length = (buffer[transport_offset + TCP_DEC_DOFF] >> 4) * 4;
		if(tcp_header_length < TCP_MIN_HDR_LEN)
			return(0);
		if(transport_offset + tcp_header_length > data_size)
			return(0);
		capture.tcp_flags = buffer[transport_offset + TCP_DEC_FLAG];
		payload = ip_total_length - ip_header_length - tcp_header_length;
	} else {
		if(transport_offset + UDP_HDR_LEN > data_size) /*Taille mini entête UDP*/
			return(0);
		payload = ip_total_length - ip_header_length - UDP_HDR_LEN;
	}
	if(payload < 0){
		return(0);
	}
	capture.payload_size = payload;
	capture.src_ip = ip_from_bytes(buffer[ETH_DEC_IP_SRC], buffer[ETH_DEC_IP_SRC + 1], buffer[ETH_DEC_IP_SRC + 2], buffer[ETH_DEC_IP_SRC + 3]);
	capture.dst_ip = ip_from_bytes(buffer[ETH_DEC_IP_DST], buffer[ETH_DEC_IP_DST + 1], buffer[ETH_DEC_IP_DST + 2], buffer[ETH_DEC_IP_DST + 3]);
	capture.src_port = (buffer[transport_offset + DEC_PORT_SRC] << 8 | buffer[transport_offset + DEC_PORT_SRC + 1]);
	capture.dst_port = (buffer[transport_offset + DEC_PORT_DST] << 8 | buffer[transport_offset + DEC_PORT_DST + 1]);
	capture.timestamp_ms = timestamp;
	*pkt = capture;
	return(1);
}