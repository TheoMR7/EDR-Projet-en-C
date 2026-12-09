#ifndef CAPTURE_H
#define CAPTURE_H

#include "packet.h"

/**
 * @brief Ouvre un socket brut AF_PACKET avec un timeout de 100 ms.
 * @pre Nécessite les privilèges root (sudo).
 * @return Descripteur de fichier du socket (>= 0) en cas de succès, -1 sinon.
 */
int		capture_init(void);
/**
 * @brief Ferme proprement le socket de capture.
 * @param socket_fd Descripteur retourné par capture_init().
 */
void 	capture_close(int socket_fd);
/**
 * @brief Capture une trame Ethernet, la décode et remplit la structure Packet.
 * @param socket_fd Descripteur de socket valide ouvert via capture_init().
 * @param pkt Pointeur vers la structure Packet à remplir (modifié uniquement si retour == 1).
 * @return 1 si un paquet IPv4 TCP/UDP valide est extrait, 0 si ignoré/timeout, -1 en cas d'erreur fatale.
 */
int 	capture_paquet(int socket_fd, Packet * pkt);

#endif