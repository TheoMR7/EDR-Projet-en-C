#include "../include/capture.h"
#include "../include/packet.h"
#include "../include/state_table.h"

void hex_dump(const unsigned char *buf, ssize_t len){
    for (ssize_t i = 0; i < len; i++){
        printf("%02x ", buf[i]);
        if ((i + 1) % 16 == 0) {
            printf("\n");
        }
    }
    printf("\n");
}

/*Ouverture d'un socket*/
int capture_init(){
    int socket_fd;
    socket_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)); /*ouvre le socket*/
    if (socket_fd < 0){
        perror("socket");
        return (-1);
    }
    return(socket_fd);
}

/*Fermeture d'un socket*/
void capture_close(int socket_fd){
    if (socket_fd >= 0)
        close(socket_fd);
}

/*Capture d'un seul packet et remplissage du packet, renvoie uniquement si un paquet valable*/
int capture_paquet(int socket_fd, Packet * pkt){
    Packet capture = {0};
    unsigned char buffer[BUFFER_SIZE];
	ssize_t data_size;
	int ip_header_length, ip_total_length, transport_offset, tcp_header_length, payload;
    unsigned long timestamp;
	
    data_size = recvfrom(socket_fd, buffer, BUFFER_SIZE, 0, NULL, NULL); /*recoit l'information du packet depuis socket_fd, le mets dans buffer et rend la taille en bytes dans data_size*/
    if (data_size < 0){
        perror("recvfrom");
        return(0);
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    timestamp = (unsigned long)ts.tv_sec * 1000UL + (unsigned long)ts.tv_nsec / 1000000UL;
    if (data_size < 34){ /*si plus petit que la taille d'un paquet ethernet mini, on veut uniquement des packets ethernet*/
        return(0);
    }
    if (((buffer[12] << 8) | buffer[13]) != 0x0800){ /*si pas IPv4*/
        return(0);
    }
    ip_header_length = ((buffer[14] & 0x0F) * 4);
    if (ip_header_length < 20){
        return(0);
    }
    switch (buffer[23]){
        case 1: capture.protocol = PROTO_ICMP; break;
        case 6: capture.protocol = PROTO_TCP; break;
        case 17: capture.protocol = PROTO_UDP; break;		
        default: capture.protocol = PROTO_UNKNOWN; break;
    }
    if (capture.protocol != PROTO_TCP && capture.protocol != PROTO_UDP){ /*si protocol est ni TCP, ni UDP*/
        return(0);
    }
    ip_total_length = (buffer[16] << 8 | buffer[17]);
    if (ip_total_length + ETH_HLEN > data_size){
        return(0);
    }
    transport_offset = ETH_HLEN + ip_header_length; /*décalage nécessaire pour atteindre les informations TCP/UDP*/
    if (capture.protocol == PROTO_TCP){
        if(transport_offset + 20 > data_size) /*Taille mini entête TCP*/
            return(0);
        tcp_header_length = (buffer[transport_offset + 12] >> 4) * 4;
        if(tcp_header_length < 20)
            return(0);
        if(transport_offset + tcp_header_length > data_size)
            return(0);
        capture.tcp_flags = buffer[transport_offset + 13];
        payload = ip_total_length - ip_header_length - tcp_header_length;
    } else {
        if(transport_offset + 8 > data_size) /*Taille mini entête UDP*/
            return(0);
        payload = ip_total_length - ip_header_length - 8;
    }
    if(payload < 0){
        return(0);
    }
    capture.payload_size = payload;
    capture.src_ip = ip_from_bytes(buffer[26],buffer[27],buffer[28],buffer[29]);
    capture.dst_ip = ip_from_bytes(buffer[30],buffer[31],buffer[32],buffer[33]);
    capture.src_port = (buffer[transport_offset] << 8 | buffer[transport_offset + 1]);
    capture.dst_port = (buffer[transport_offset + 2] << 8 | buffer[transport_offset + 3]);
    capture.timestamp_ms = timestamp;
    *pkt = capture;
    return(1);
}

    // printf("%zd bytes dans le paquet\n", data_size); /*nombre de bytes total*/
    // printf("protocol = %d\n", (int)capture.protocol);/*type de protocol 6 ou 17 actuellement*/
    // printf("src_port = %d ; dst_port = %d\n", capture.src_port, capture.dst_port);/*ports source et destination*/
    // printf("Source = %s | Destination = %s\n", s,d);
    // hex_dump(buffer, data_size);
    // printf("\n");

// int main(){
//     Packet pkt;
//     char s[16],d[16];
//     int socket_fd = capture_init();
//     int valid;
//     while (1)
//     {
//         valid = capture_paquet(socket_fd, &pkt);
//         if (valid == 1)
//         {
//             ip_to_string(pkt.src_ip,s,sizeof(s));
//             ip_to_string(pkt.dst_ip,d,sizeof(d));
//             printf("Source = %s | Destination = %s\n", s,d);
//         }
//         else if (valid == -1)
//             break;
//         /*Blablabla imprimer le packet*/
//     }
    
//     capture_close(socket_fd);
//     return(EXIT_SUCCESS);
// }