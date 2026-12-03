/*
 * stats_graph.h
 * -------------
 * Module de visualisation graphique avec SDL2 et SDL2_gfx (cours Kevin Trancho).
 * Permet d'afficher en temps reel ou a posteriori les statistiques reseau :
 *   - Repartition des protocoles captures (TCP / UDP / SYN)
 *   - Repartition des alertes par gravite (INFO / WARNING / CRITICAL)
 *   - Courbe du debit reseau (paquets par seconde)
 *   - Flux en direct des dernieres captures reseau
 */

#ifndef STATS_GRAPH_H
#define STATS_GRAPH_H

#include "packet.h"
#include "state_table.h"
#include "rules_engine.h"
#include "alert.h"

#define GRAPH_HISTORY_LEN 30
#define GRAPH_RECENT_MAX  10

typedef struct CapturedLine CapturedLine;
struct CapturedLine {
    char text[128];
    int  is_alert;
    ProtocolType protocol;
};

typedef struct GraphStats GraphStats;
struct GraphStats {
    unsigned long total_packets;
    unsigned long tcp_packets;
    unsigned long udp_packets;
    unsigned long syn_packets;
    unsigned long total_bytes;

    unsigned long alerts_info;
    unsigned long alerts_warning;
    unsigned long alerts_critical;

    int           history[GRAPH_HISTORY_LEN];
    int           history_count;
    unsigned long current_sec_packets;
    unsigned long last_tick_ms;

    CapturedLine  recent[GRAPH_RECENT_MAX];
    int           recent_count;
    int           recent_head;
};

/* Initialise tous les compteurs et l'historique graphique a zero. */
void graph_stats_init(GraphStats * stats);

/* Enregistre un paquet capture dans les compteurs et le journal recent. */
void graph_stats_record_packet(GraphStats * stats, const Packet * pkt, int alert_triggered);

/* Incremente le compteur correspondant a la gravite d'une alerte. */
void graph_stats_record_alert(GraphStats * stats, AlertSeverity severity);

/* Charge les compteurs d'alertes depuis le fichier alerts.json. */
void graph_stats_load_alerts_file(GraphStats * stats, const char * filepath);

/* Ouvre la fenetre SDL2 en mode capture temps reel (affiche chaque paquet capture). */
void graph_run_live_monitor(SessionTable * flow_table,
                            RulesEngine * engine,
                            GraphStats * stats,
                            int socket_fd);

/* Ouvre la fenetre SDL2 en mode consultation (statistiques deja capturees). */
void graph_show_snapshot(const SessionTable * flow_table, const GraphStats * stats);

#endif
