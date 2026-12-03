/*
 * stats_graph.c
 * -------------
 * Implementation du tableau de bord graphique avec SDL2 et SDL2_gfx,
 * conforme au style et aux fonctions vues dans le cours de Kevin Trancho.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <SDL2/SDL.h>
#include <SDL2/SDL2_gfxPrimitives.h>
#include "stats_graph.h"
#include "capture.h"

#define WIN_WIDTH  1000
#define WIN_HEIGHT 660

/* Initialise a zero la structure de statistiques graphiques. */
void graph_stats_init(GraphStats * stats) {
    if (stats == NULL) {
        return;
    }
    memset(stats, 0, sizeof(GraphStats));
}

/* Ajoute un point dans l'historique glissant (paquets par seconde). */
static void graph_stats_push_history(GraphStats * stats, int value) {
    int i;

    if (stats == NULL) {
        return;
    }
    if (stats->history_count < GRAPH_HISTORY_LEN) {
        stats->history[stats->history_count] = value;
        ++(stats->history_count);
    } else {
        for (i = 0; i < GRAPH_HISTORY_LEN - 1; ++i) {
            stats->history[i] = stats->history[i + 1];
        }
        stats->history[GRAPH_HISTORY_LEN - 1] = value;
    }
}

/* Enregistre un paquet capture dans les statistiques et la liste recente. */
void graph_stats_record_packet(GraphStats * stats, const Packet * pkt, int alert_triggered) {
    char src_str[16];
    char dst_str[16];
    const char * proto_str = "AUTRE";
    const char * flag_str  = "";
    int slot;

    if (stats == NULL || pkt == NULL) {
        return;
    }

    ++(stats->total_packets);
    ++(stats->current_sec_packets);
    stats->total_bytes += (unsigned long)pkt->payload_size;

    if (pkt->protocol == PROTO_TCP) {
        ++(stats->tcp_packets);
        proto_str = "TCP";
        if ((pkt->tcp_flags & TCP_FLAG_SYN) && !(pkt->tcp_flags & TCP_FLAG_ACK)) {
            ++(stats->syn_packets);
            flag_str = " [SYN]";
        } else if (pkt->tcp_flags & TCP_FLAG_RST) {
            flag_str = " [RST]";
        } else if (pkt->tcp_flags & TCP_FLAG_FIN) {
            flag_str = " [FIN]";
        } else if (pkt->tcp_flags & TCP_FLAG_ACK) {
            flag_str = " [ACK]";
        }
    } else if (pkt->protocol == PROTO_UDP) {
        ++(stats->udp_packets);
        proto_str = "UDP";
    }

    ip_to_string(pkt->src_ip, src_str, sizeof(src_str));
    ip_to_string(pkt->dst_ip, dst_str, sizeof(dst_str));

    slot = stats->recent_head;
    snprintf(stats->recent[slot].text, sizeof(stats->recent[slot].text),
             "[%-3s] %-15s:%-5u -> %-15s:%-5u | %5d o%s%s",
             proto_str,
             src_str, (unsigned int)pkt->src_port,
             dst_str, (unsigned int)pkt->dst_port,
             pkt->payload_size,
             flag_str,
             alert_triggered ? "  [ALERTE !]" : "");
    stats->recent[slot].is_alert = alert_triggered;
    stats->recent[slot].protocol = pkt->protocol;

    stats->recent_head = (stats->recent_head + 1) % GRAPH_RECENT_MAX;
    if (stats->recent_count < GRAPH_RECENT_MAX) {
        ++(stats->recent_count);
    }
}

/* Enregistre une alerte selon son niveau de gravite. */
void graph_stats_record_alert(GraphStats * stats, AlertSeverity severity) {
    if (stats == NULL) {
        return;
    }
    if (severity == ALERT_INFO) {
        ++(stats->alerts_info);
    } else if (severity == ALERT_WARNING) {
        ++(stats->alerts_warning);
    } else if (severity == ALERT_CRITICAL) {
        ++(stats->alerts_critical);
    }
}

/* Relit alerts.json pour synchroniser les compteurs d'alertes existants. */
void graph_stats_load_alerts_file(GraphStats * stats, const char * filepath) {
    FILE * fp = NULL;
    char ligne[512];

    if (stats == NULL || filepath == NULL) {
        return;
    }

    fp = fopen(filepath, "r");
    if (fp == NULL) {
        return;
    }

    stats->alerts_info = 0;
    stats->alerts_warning = 0;
    stats->alerts_critical = 0;

    while (fgets(ligne, sizeof(ligne), fp) != NULL) {
        if (strstr(ligne, "\"CRITICAL\"") != NULL) {
            ++(stats->alerts_critical);
        } else if (strstr(ligne, "\"WARNING\"") != NULL) {
            ++(stats->alerts_warning);
        } else if (strstr(ligne, "\"INFO\"") != NULL) {
            ++(stats->alerts_info);
        }
    }

    fclose(fp);
}

/* Dessine une barre verticale avec sa valeur numerique au-dessus et sa legende dessous. */
static void draw_bar(SDL_Renderer * ecran,
                     Sint16 x, Sint16 base_y, Sint16 width, Sint16 max_h,
                     unsigned long value, unsigned long max_val,
                     Uint8 r, Uint8 g, Uint8 b, const char * label) {
    Sint16 bar_h;
    char val_str[32];

    if (max_val == 0) {
        max_val = 1;
    }
    bar_h = (Sint16)((value * (unsigned long)max_h) / max_val);
    if (value > 0 && bar_h < 4) {
        bar_h = 4;
    }

    boxRGBA(ecran, x, (Sint16)(base_y - bar_h), (Sint16)(x + width), base_y, r, g, b, 255);
    rectangleRGBA(ecran, x, (Sint16)(base_y - bar_h), (Sint16)(x + width), base_y, 230, 230, 230, 255);

    snprintf(val_str, sizeof(val_str), "%lu", value);
    stringRGBA(ecran, (Sint16)(x + 8), (Sint16)(base_y - bar_h - 14), val_str, 255, 255, 255, 255);
    stringRGBA(ecran, (Sint16)(x + 4), (Sint16)(base_y + 8), label, 220, 220, 220, 255);
}

/* Dessine l'ensemble du tableau de bord SDL2 (4 panneaux). */
static void render_dashboard(SDL_Renderer * ecran,
                             const SessionTable * flow_table,
                             const GraphStats * stats,
                             int is_live) {
    char header_buf[160];
    unsigned long max_proto = 1;
    unsigned long max_alert = 1;
    int max_hist = 1;
    int i;
    int idx;
    Sint16 x1, y1, x2, y2;
    Sint16 row_y;
    unsigned int active_sess = 0;

    if (flow_table != NULL) {
        active_sess = flow_table->active_sessions;
    }

    /* Fond sombre principal */
    SDL_SetRenderDrawColor(ecran, 24, 27, 34, 255);
    SDL_RenderClear(ecran);

    /* Bandeau superieur */
    boxRGBA(ecran, 0, 0, WIN_WIDTH, 48, 36, 42, 54, 255);
    lineRGBA(ecran, 0, 48, WIN_WIDTH, 48, 80, 140, 220, 255);
    snprintf(header_buf, sizeof(header_buf),
             "ESGI MINI-EDR [%s] | Paquets: %lu | Octets: %lu | Sessions: %u | ECHAP pour quitter",
             is_live ? "CAPTURE EN DIRECT" : "INSTANTANE",
             stats->total_packets,
             stats->total_bytes,
             active_sess);
    stringRGBA(ecran, 20, 20, header_buf, 240, 245, 255, 255);

    /* ===================================================================== */
    /* PANNEAU 1 (Haut-Gauche) : Histogramme des protocoles captures         */
    /* ===================================================================== */
    boxRGBA(ecran, 20, 65, 485, 275, 32, 36, 46, 255);
    rectangleRGBA(ecran, 20, 65, 485, 275, 70, 80, 100, 255);
    stringRGBA(ecran, 35, 78, "1. CAPTURES PAR PROTOCOLE (TCP / UDP / SYN)", 140, 200, 255, 255);

    lineRGBA(ecran, 55, 245, 455, 245, 180, 180, 180, 255);
    lineRGBA(ecran, 55, 105, 55, 245, 180, 180, 180, 255);

    if (stats->tcp_packets > max_proto) max_proto = stats->tcp_packets;
    if (stats->udp_packets > max_proto) max_proto = stats->udp_packets;
    if (stats->syn_packets > max_proto) max_proto = stats->syn_packets;

    draw_bar(ecran, 95,  245, 75, 115, stats->tcp_packets, max_proto, 66, 165, 245, "TCP");
    draw_bar(ecran, 215, 245, 75, 115, stats->udp_packets, max_proto, 102, 187, 106, "UDP");
    draw_bar(ecran, 335, 245, 75, 115, stats->syn_packets, max_proto, 255, 202, 40, "TCP SYN");

    /* ===================================================================== */
    /* PANNEAU 2 (Haut-Droite) : Histogramme des alertes par gravite         */
    /* ===================================================================== */
    boxRGBA(ecran, 515, 65, 980, 275, 32, 36, 46, 255);
    rectangleRGBA(ecran, 515, 65, 980, 275, 70, 80, 100, 255);
    stringRGBA(ecran, 530, 78, "2. ALERTES DETECTEES PAR GRAVITE", 255, 180, 120, 255);

    lineRGBA(ecran, 550, 245, 950, 245, 180, 180, 180, 255);
    lineRGBA(ecran, 550, 105, 550, 245, 180, 180, 180, 255);

    if (stats->alerts_info > max_alert)     max_alert = stats->alerts_info;
    if (stats->alerts_warning > max_alert)  max_alert = stats->alerts_warning;
    if (stats->alerts_critical > max_alert) max_alert = stats->alerts_critical;

    draw_bar(ecran, 590, 245, 75, 115, stats->alerts_info,     max_alert, 41, 182, 246, "INFO");
    draw_bar(ecran, 710, 245, 75, 115, stats->alerts_warning,  max_alert, 255, 167, 38, "WARNING");
    draw_bar(ecran, 830, 245, 75, 115, stats->alerts_critical, max_alert, 239, 83, 80,  "CRITICAL");

    /* ===================================================================== */
    /* PANNEAU 3 (Milieu) : Courbe d'activite reseau (paquets / seconde)     */
    /* ===================================================================== */
    boxRGBA(ecran, 20, 290, 980, 445, 32, 36, 46, 255);
    rectangleRGBA(ecran, 20, 290, 980, 445, 70, 80, 100, 255);
    stringRGBA(ecran, 35, 302, "3. COURBE DU DEBIT RESEAU (PAQUETS CAPTURES / SECONDE)", 130, 230, 170, 255);

    lineRGBA(ecran, 55, 425, 955, 425, 180, 180, 180, 255);
    lineRGBA(ecran, 55, 322, 55,  425, 180, 180, 180, 255);

    for (i = 0; i < stats->history_count; ++i) {
        if (stats->history[i] > max_hist) {
            max_hist = stats->history[i];
        }
    }

    if (stats->history_count == 0) {
        stringRGBA(ecran, 360, 370, "En attente de trafic reseau...", 160, 165, 175, 255);
    } else {
        for (i = 0; i < stats->history_count; ++i) {
            x1 = (Sint16)(65 + (i * 880) / (GRAPH_HISTORY_LEN - 1));
            y1 = (Sint16)(425 - (stats->history[i] * 95) / max_hist);
            filledCircleRGBA(ecran, x1, y1, 3, 102, 230, 160, 255);

            if (i + 1 < stats->history_count) {
                x2 = (Sint16)(65 + ((i + 1) * 880) / (GRAPH_HISTORY_LEN - 1));
                y2 = (Sint16)(425 - (stats->history[i + 1] * 95) / max_hist);
                lineRGBA(ecran, x1, y1, x2, y2, 70, 210, 140, 255);
            }
        }
    }

    /* ===================================================================== */
    /* PANNEAU 4 (Bas) : Flux en direct des dernieres captures reseau        */
    /* ===================================================================== */
    boxRGBA(ecran, 20, 460, 980, 645, 32, 36, 46, 255);
    rectangleRGBA(ecran, 20, 460, 980, 645, 70, 80, 100, 255);
    stringRGBA(ecran, 35, 470, "4. DERNIERES CAPTURES RESEAU (FLUX EN DIRECT)", 255, 220, 120, 255);

    if (stats->recent_count == 0) {
        stringRGBA(ecran, 360, 550, "Aucun paquet capture pour le moment.", 160, 165, 175, 255);
    } else {
        row_y = 490;
        for (i = 0; i < stats->recent_count; ++i) {
            idx = (stats->recent_head - 1 - i + GRAPH_RECENT_MAX) % GRAPH_RECENT_MAX;
            if (stats->recent[idx].is_alert) {
                boxRGBA(ecran, 30, (Sint16)(row_y - 2), 970, (Sint16)(row_y + 11), 110, 30, 35, 255);
                stringRGBA(ecran, 38, row_y, stats->recent[idx].text, 255, 210, 210, 255);
            } else if (stats->recent[idx].protocol == PROTO_TCP) {
                stringRGBA(ecran, 38, row_y, stats->recent[idx].text, 150, 210, 255, 255);
            } else {
                stringRGBA(ecran, 38, row_y, stats->recent[idx].text, 150, 235, 170, 255);
            }
            row_y = (Sint16)(row_y + 15);
        }
    }

    SDL_RenderPresent(ecran);
}

/* Surveillance reseau temps reel avec affichage graphique SDL2. */
void graph_run_live_monitor(SessionTable * flow_table,
                            RulesEngine * engine,
                            GraphStats * stats,
                            int socket_fd) {
    SDL_Window * window = NULL;
    SDL_Renderer * ecran = NULL;
    SDL_Event event;
    Packet pkt;
    SessionEntry * session = NULL;
    int running = 1;
    int captured;
    int batch;
    int alert_count;
    Uint32 now_ms;

    if (flow_table == NULL || engine == NULL || stats == NULL || socket_fd < 0) {
        return;
    }

    if (SDL_Init(SDL_INIT_VIDEO) != 0) {
        fprintf(stderr, "Error in SDL_Init : %s\n", SDL_GetError());
        return;
    }

    if (SDL_CreateWindowAndRenderer(WIN_WIDTH, WIN_HEIGHT, SDL_WINDOW_SHOWN, &window, &ecran) != 0) {
        fprintf(stderr, "Error in SDL_CreateWindowAndRenderer : %s\n", SDL_GetError());
        SDL_Quit();
        return;
    }

    SDL_SetWindowTitle(window, "ESGI Mini-EDR - Surveillance Reseau en Direct (SDL2)");
    stats->last_tick_ms = (unsigned long)SDL_GetTicks();

    while (running) {
        /* 1. Gestion des evenements clavier / fenetre */
        while (SDL_PollEvent(&event)) {
            if (event.type == SDL_QUIT) {
                running = 0;
            } else if (event.type == SDL_KEYDOWN && event.key.keysym.sym == SDLK_ESCAPE) {
                running = 0;
            }
        }

        /* 2. Capture d'un lot de paquets reseau (sans bloquer la fenetre) */
        for (batch = 0; batch < 15 && running; ++batch) {
            captured = capture_paquet(socket_fd, &pkt);
            if (!captured) {
                break;
            }
            session = session_table_update(flow_table, &pkt);
            alert_count = engine_inspect_packet(engine, &pkt, session);
            graph_stats_record_packet(stats, &pkt, alert_count > 0);
        }

        /* 3. Mise a jour de la courbe toutes les secondes */
        now_ms = SDL_GetTicks();
        if ((unsigned long)now_ms - stats->last_tick_ms >= 1000UL) {
            graph_stats_push_history(stats, (int)stats->current_sec_packets);
            stats->current_sec_packets = 0;
            stats->last_tick_ms = (unsigned long)now_ms;
        }

        /* 4. Rafraichissement graphique (~60 FPS max) */
        render_dashboard(ecran, flow_table, stats, 1);
        SDL_Delay(1000 / 60);
    }

    SDL_DestroyRenderer(ecran);
    SDL_DestroyWindow(window);
    SDL_Quit();
}

/* Affichage instantane (consultation hors capture) des graphiques SDL2. */
void graph_show_snapshot(const SessionTable * flow_table, const GraphStats * stats) {
    SDL_Window * window = NULL;
    SDL_Renderer * ecran = NULL;
    SDL_Event event;
    int running = 1;

    if (stats == NULL) {
        return;
    }

    if (SDL_Init(SDL_INIT_VIDEO) != 0) {
        fprintf(stderr, "Error in SDL_Init : %s\n", SDL_GetError());
        return;
    }

    if (SDL_CreateWindowAndRenderer(WIN_WIDTH, WIN_HEIGHT, SDL_WINDOW_SHOWN, &window, &ecran) != 0) {
        fprintf(stderr, "Error in SDL_CreateWindowAndRenderer : %s\n", SDL_GetError());
        SDL_Quit();
        return;
    }

    SDL_SetWindowTitle(window, "ESGI Mini-EDR - Tableau de Bord Statistique (SDL2)");

    while (running) {
        while (SDL_PollEvent(&event)) {
            if (event.type == SDL_QUIT) {
                running = 0;
            } else if (event.type == SDL_KEYDOWN && event.key.keysym.sym == SDLK_ESCAPE) {
                running = 0;
            }
        }

        render_dashboard(ecran, flow_table, stats, 0);
        SDL_Delay(1000 / 60);
    }

    SDL_DestroyRenderer(ecran);
    SDL_DestroyWindow(window);
    SDL_Quit();
}
