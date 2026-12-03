/*
 * menu.c
 * ------
 * Interface interactive du Mini-EDR/NIDS en terminal, integre avec :
 *   - Capture reseau bas niveau (capture.h)
 *   - Suivi d'etat et ABR Whitelist/Blacklist (state_table.h)
 *   - Moteur de regles et plugins dynamiques .so (rules_engine.h)
 *   - Journalisation JSON des alertes (alert.h)
 *   - Tableau de bord graphique SDL2 / SDL2_gfx (stats_graph.h)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include "menu.h"
#include "capture.h"
#include "state_table.h"
#include "rules_engine.h"
#include "alert.h"
#include "stats_graph.h"

#define ALERTS_FILE_PATH    "logs/alerts.log"
#define WHITELIST_FILE_PATH "config/whitelist.conf"
#define BLACKLIST_FILE_PATH "config/blacklist.conf"
#define RULES_FILE_PATH     "config/rules.conf"
#define PLUGIN_DOT10_PATH   "extensions/rules_dot10.so"

/* Drapeau atomique modifie par SIGINT (Ctrl+C) pour arreter proprement la capture. */
static volatile sig_atomic_t g_capture_running = 0;

/* Contexte global du module menu pour partager l'etat entre le menu et les sous-menus. */
static SessionTable g_flow_table;
static RulesEngine  g_engine;
static GraphStats   g_stats;
static int          g_initialized = 0;

/* Gestionnaire du signal SIGINT (Ctrl+C). */
static void handle_sigint(int sig) {
    (void)sig;
    g_capture_running = 0;
}

/* Vide le tampon d'entree standard apres un scanf() pour eviter les boucles infinies. */
static void vider_tampon(void) {
    int c;
    while ((c = getchar()) != '\n' && c != EOF) {
        /* Consomme les caracteres restants */
    }
}

/* Callback d'alerte : affiche, journalise en JSON et met a jour les compteurs SDL2. */
static void edr_alert_callback(const Alert * alert, void * user_context) {
    if (alert == NULL) {
        return;
    }
    alert_callback_json(alert, user_context);
    graph_stats_record_alert(&g_stats, alert->severity);
}

/* Initialise une seule fois les structures principales (table, moteur, plugins, stats). */
static void edr_init_once(void) {
    if (g_initialized) {
        return;
    }
    session_table_init(&g_flow_table);
    graph_stats_init(&g_stats);
    graph_stats_load_alerts_file(&g_stats, ALERTS_FILE_PATH);

    engine_init(&g_engine, edr_alert_callback, (void *)ALERTS_FILE_PATH);
    engine_load_rules_config(&g_engine, RULES_FILE_PATH);
    engine_load_configs(&g_engine, WHITELIST_FILE_PATH, BLACKLIST_FILE_PATH);
    engine_load_plugin(&g_engine, PLUGIN_DOT10_PATH, "Plugin_Heuristique_Dot10");

    g_initialized = 1;
}

/* Libere proprement toutes les ressources allouees avant la sortie (0 fuite Valgrind). */
static void edr_shutdown(void) {
    if (!g_initialized) {
        return;
    }
    session_table_free(&g_flow_table);
    engine_free(&g_engine);
    g_initialized = 0;
}

/* Efface le terminal. */
void effacer_terminal(void) {
    if (system("clear") == -1) {
        printf("Erreur lors de l'effacement du terminal.\n");
    }
}

/* Attend que l'utilisateur appuie sur Entree. */
void attendre_entree(void) {
    printf("\nAppuyez sur Entree pour continuer...");
    getchar();
}

/* Lance la surveillance reseau en mode terminal (arret propre par Ctrl+C). */
static void demarrer_surveillance_console(void) {
    int socket_fd;
    Packet pkt;
    SessionEntry * session = NULL;
    int alert_count;
    char src_str[16];
    char dst_str[16];

    socket_fd = capture_init();
    if (socket_fd < 0) {
        printf("Impossible d'ouvrir le raw socket. Lancez avec : sudo ./esgi_edr\n");
        attendre_entree();
        return;
    }

    printf("=== SURVEILLANCE RESEAU DEMARREE (Ctrl+C pour arreter) ===\n\n");
    g_capture_running = 1;
    signal(SIGINT, handle_sigint);

    while (g_capture_running) {
        if (capture_paquet(socket_fd, &pkt)) {
            session = session_table_update(&g_flow_table, &pkt);
            alert_count = engine_inspect_packet(&g_engine, &pkt, session);
            graph_stats_record_packet(&g_stats, &pkt, alert_count > 0);

            ip_to_string(pkt.src_ip, src_str, sizeof(src_str));
            ip_to_string(pkt.dst_ip, dst_str, sizeof(dst_str));
            printf("[%s] %s:%u -> %s:%u (%d octets)\n",
                   (pkt.protocol == PROTO_TCP) ? "TCP" : "UDP",
                   src_str, (unsigned int)pkt.src_port,
                   dst_str, (unsigned int)pkt.dst_port,
                   pkt.payload_size);
        }
    }

    signal(SIGINT, SIG_DFL);
    capture_close(socket_fd);
    printf("\n=== SURVEILLANCE ARRETEE PROPREMENT ===\n");
    attendre_entree();
}

/* Lance la surveillance reseau avec tableau de bord graphique SDL2 en temps reel. */
static void demarrer_surveillance_graphique(void) {
    int socket_fd;

    socket_fd = capture_init();
    if (socket_fd < 0) {
        printf("Impossible d'ouvrir le raw socket. Lancez avec : sudo ./esgi_edr\n");
        attendre_entree();
        return;
    }

    printf("Ouverture de la fenetre SDL2 (appuyez sur ECHAP pour revenir au menu)...\n");
    graph_run_live_monitor(&g_flow_table, &g_engine, &g_stats, socket_fd);
    capture_close(socket_fd);
}

/* Sous-menu de gestion des regles (affichage et activation/desactivation). */
static void gerer_menu_regles(void) {
    int choix = -1;
    int i;
    int rule_id;
    int new_state;

    do {
        effacer_terminal();
        printf("\n========================================\n");
        printf("           GESTION DES REGLES\n");
        printf("========================================\n\n");

        for (i = 0; i < g_engine.rules_len; ++i) {
            printf("  [%d] %-32s | Etat: %s\n",
                   g_engine.rules[i].id,
                   g_engine.rules[i].name,
                   g_engine.rules[i].enabled ? "ACTIVE" : "DESACTIVEE");
        }

        printf("\n  Seuils actifs : SYN=%u | DoS=%lu octets | Auto-ban=%s\n",
               g_engine.syn_scan_threshold,
               g_engine.dos_bytes_threshold,
               g_engine.auto_ban_attackers ? "OUI" : "NON");
        printf("\n[1] Activer / Desactiver une regle\n");
        printf("[0] Retour au menu principal\n");
        printf("========================================\n");
        printf("Votre choix : ");

        if (scanf("%d", &choix) != 1) {
            vider_tampon();
            choix = -1;
            continue;
        }
        vider_tampon();

        if (choix == 1) {
            printf("ID de la regle a modifier : ");
            if (scanf("%d", &rule_id) != 1) {
                vider_tampon();
                continue;
            }
            vider_tampon();
            printf("Nouvel etat (1 = ACTIVE, 0 = DESACTIVEE) : ");
            if (scanf("%d", &new_state) != 1) {
                vider_tampon();
                continue;
            }
            vider_tampon();

            if (engine_set_rule_state(&g_engine, rule_id, new_state)) {
                printf("Regle %d mise a jour avec succes.\n", rule_id);
            } else {
                printf("ID de regle introuvable.\n");
            }
            attendre_entree();
        }
    } while (choix != 0);
}

/* Affiche le menu principal. */
void afficher_menu(void) {
    printf("\n=============================================\n");
    printf("              ESGI MINI-EDR / NIDS\n");
    printf("=============================================\n\n");
    printf("[1] Demarrer la surveillance (Console)\n");
    printf("[2] Surveillance reseau graphique (SDL2 Live)\n");
    printf("[3] Afficher les alertes (alerts.json)\n");
    printf("[4] Connexions reseau actives (SessionTable)\n");
    printf("[5] Whitelist / Blacklist (ABR)\n");
    printf("[6] Gestion des regles & plugins\n");
    printf("[7] Tableau de bord graphique (SDL2)\n");
    printf("[8] Etat du systeme\n\n");
    printf("[0] Quitter\n\n");
    printf("=============================================\n");
}

/* Boucle interactive principale de l'application EDR. */
void gerer_menu(void) {
    int quitter = 0;
    int choix;
    char reponse;

    edr_init_once();

    do {
        effacer_terminal();
        afficher_menu();
        printf("Quelle fonctionnalite souhaitez-vous utiliser : ");

        if (scanf("%d", &choix) != 1) {
            vider_tampon();
            printf("Saisie invalide.\n");
            attendre_entree();
            continue;
        }
        vider_tampon();

        switch (choix) {
            case 0:
                printf("Etes-vous sur ? [Y/N] : ");
                if (scanf(" %c", &reponse) != 1) {
                    vider_tampon();
                    break;
                }
                vider_tampon();
                if (reponse == 'y' || reponse == 'Y') {
                    effacer_terminal();
                    printf("Fermeture propre de l'EDR et liberation memoire...\n");
                    quitter = 1;
                }
                break;

            case 1:
                effacer_terminal();
                demarrer_surveillance_console();
                break;

            case 2:
                effacer_terminal();
                demarrer_surveillance_graphique();
                break;

            case 3:
                effacer_terminal();
                printf("=== JOURNAL DES ALERTES (%s) ===\n\n", ALERTS_FILE_PATH);
                afficher_fichier(ALERTS_FILE_PATH);
                attendre_entree();
                break;

            case 4:
                effacer_terminal();
                session_table_print_summary(&g_flow_table);
                attendre_entree();
                break;

            case 5:
                effacer_terminal();
                gerer_menu_listes();
                break;

            case 6:
                effacer_terminal();
                gerer_menu_regles();
                break;

            case 7:
                effacer_terminal();
                graph_stats_load_alerts_file(&g_stats, ALERTS_FILE_PATH);
                printf("Ouverture du tableau de bord SDL2 (ECHAP pour quitter)...\n");
                graph_show_snapshot(&g_flow_table, &g_stats);
                break;

            case 8:
                effacer_terminal();
                printf("=== ETAT DU SYSTEME MINI-EDR ===\n\n");
                printf("  Paquets traites  : %lu\n", g_flow_table.total_packets_processed);
                printf("  Sessions actives : %u\n", g_flow_table.active_sessions);
                printf("  Regles chargees  : %d\n", g_engine.rules_len);
                printf("  Seuil SYN Scan   : %u\n", g_engine.syn_scan_threshold);
                printf("  Seuil DoS        : %lu octets\n", g_engine.dos_bytes_threshold);
                printf("  Auto-ban actif   : %s\n", g_engine.auto_ban_attackers ? "OUI" : "NON");
                attendre_entree();
                break;

            default:
                printf("Choix invalide.\n");
                attendre_entree();
                break;
        }
    } while (quitter == 0);

    edr_shutdown();
}

/* Affiche le sous-menu Whitelist / Blacklist. */
void afficher_menu_listes(void) {
    printf("\n========================================\n");
    printf("          WHITELIST / BLACKLIST\n");
    printf("========================================\n\n");
    printf("[1] Afficher la whitelist (ABR en memoire)\n");
    printf("[2] Afficher la blacklist (ABR en memoire)\n");
    printf("[3] Ajouter une adresse IP\n");
    printf("[4] Supprimer une adresse IP\n\n");
    printf("[0] Retour au menu principal\n\n");
    printf("========================================\n");
}

/* Gere les operations sur les arbres binaires Whitelist / Blacklist + sauvegarde disque. */
void gerer_menu_listes(void) {
    int choix = -1;
    int type_liste;
    char ip_str[32];
    char comment[64];
    unsigned int ip_val;

    edr_init_once();

    do {
        effacer_terminal();
        afficher_menu_listes();
        printf("Votre choix : ");

        if (scanf("%d", &choix) != 1) {
            vider_tampon();
            choix = -1;
            continue;
        }
        vider_tampon();

        switch (choix) {
            case 1:
                effacer_terminal();
                printf("\n=== WHITELIST ===\n");
                ip_tree_print(g_engine.whitelist);
                attendre_entree();
                break;

            case 2:
                effacer_terminal();
                printf("\n=== BLACKLIST ===\n");
                ip_tree_print(g_engine.blacklist);
                attendre_entree();
                break;

            case 3:
                printf("Liste cible (1 = Whitelist, 2 = Blacklist) : ");
                if (scanf("%d", &type_liste) != 1) {
                    vider_tampon();
                    break;
                }
                vider_tampon();
                printf("Adresse IPv4 (ex: 192.168.1.50) : ");
                if (scanf("%31s", ip_str) != 1) {
                    vider_tampon();
                    break;
                }
                vider_tampon();
                if (!ip_from_string(ip_str, &ip_val)) {
                    printf("Format d'adresse IPv4 invalide.\n");
                    attendre_entree();
                    break;
                }
                printf("Commentaire (sans espaces, ex: Admin) : ");
                if (scanf("%63s", comment) != 1) {
                    snprintf(comment, sizeof(comment), "Manuel");
                }
                vider_tampon();

                if (type_liste == 1) {
                    ip_tree_insert(&(g_engine.whitelist), ip_val, comment);
                    ip_tree_save_file(g_engine.whitelist, WHITELIST_FILE_PATH);
                    printf("IP %s ajoutee a la Whitelist et sauvegardee.\n", ip_str);
                } else if (type_liste == 2) {
                    ip_tree_insert(&(g_engine.blacklist), ip_val, comment);
                    ip_tree_save_file(g_engine.blacklist, BLACKLIST_FILE_PATH);
                    printf("IP %s ajoutee a la Blacklist et sauvegardee.\n", ip_str);
                } else {
                    printf("Liste invalide.\n");
                }
                attendre_entree();
                break;

            case 4:
                printf("Liste cible (1 = Whitelist, 2 = Blacklist) : ");
                if (scanf("%d", &type_liste) != 1) {
                    vider_tampon();
                    break;
                }
                vider_tampon();
                printf("Adresse IPv4 a supprimer : ");
                if (scanf("%31s", ip_str) != 1) {
                    vider_tampon();
                    break;
                }
                vider_tampon();
                if (!ip_from_string(ip_str, &ip_val)) {
                    printf("Format d'adresse IPv4 invalide.\n");
                    attendre_entree();
                    break;
                }

                if (type_liste == 1) {
                    if (ip_tree_remove(&(g_engine.whitelist), ip_val)) {
                        ip_tree_save_file(g_engine.whitelist, WHITELIST_FILE_PATH);
                        printf("IP %s supprimee de la Whitelist.\n", ip_str);
                    } else {
                        printf("IP introuvable dans la Whitelist.\n");
                    }
                } else if (type_liste == 2) {
                    if (ip_tree_remove(&(g_engine.blacklist), ip_val)) {
                        ip_tree_save_file(g_engine.blacklist, BLACKLIST_FILE_PATH);
                        printf("IP %s supprimee de la Blacklist.\n", ip_str);
                    } else {
                        printf("IP introuvable dans la Blacklist.\n");
                    }
                } else {
                    printf("Liste invalide.\n");
                }
                attendre_entree();
                break;

            case 0:
                break;

            default:
                printf("Choix invalide.\n");
                attendre_entree();
                break;
        }
    } while (choix != 0);
}

/* Ouvre un fichier texte en lecture et affiche son contenu ligne par ligne. */
void afficher_fichier(const char * chemin) {
    FILE * fichier = NULL;
    char ligne[256];

    if (chemin == NULL) {
        return;
    }

    fichier = fopen(chemin, "r");
    if (fichier == NULL) {
        printf("Impossible d'ouvrir le fichier '%s'.\n", chemin);
        return;
    }

    while (fgets(ligne, sizeof(ligne), fichier) != NULL) {
        printf("%s", ligne);
    }

    fclose(fichier);
}
