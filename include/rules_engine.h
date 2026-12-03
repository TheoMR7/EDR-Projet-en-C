/* Moteur de regles modulaire, pointeurs de fonctions et plugins dynamiques.
 * Ce fichier expose la structure interne du moteur et toutes ses operations
 * publiques: ajout de regles, chargement de plugins et inspection de paquets.
 */
#ifndef RULES_ENGINE_H
#define RULES_ENGINE_H

#include "packet.h"
#include "state_table.h"
#include "alert.h"

/* Définition du type de fonction de rappel pour la gestion des alertes.*/
typedef int (*RuleCheckFunc)(const Packet * pkt, const SessionEntry * session, Alert * out_alert);

typedef struct DetectionRule DetectionRule;
struct DetectionRule {
    int           id;
    char          name[64];
    int           enabled;
    RuleCheckFunc check;
    void *        dl_handle;
};
/* Définition du type de fonction de rappel pour la gestion des alertes.*/
typedef void (*AlertCallback)(const Alert * alert, void * user_context);

typedef struct RulesEngine RulesEngine;
struct RulesEngine {
    IpNode *        whitelist;
    IpNode *        blacklist;
    int             auto_ban_attackers;
    DetectionRule * rules;
    int             rules_len;
    int             rules_capacity;
    unsigned int    syn_scan_threshold;
    unsigned long   dos_bytes_threshold;
    AlertCallback   on_alert;
    void *          alert_ctx;
};
/* Initialisation du moteur de règles avec une fonction de rappel pour les alertes.*/
void engine_init(RulesEngine * engine, AlertCallback callback, void * callback_ctx);
int  engine_load_configs(RulesEngine * engine, const char * wl_path, const char * bl_path);
void engine_free(RulesEngine * engine);

int  engine_add_rule(RulesEngine * engine, const char * name, RuleCheckFunc check_func);
int  engine_load_plugin(RulesEngine * engine, const char * so_filepath, const char * rule_name);
/* Charge la configuration des seuils (syn_scan, dos_bytes, auto_ban) */
int  engine_load_rules_config(RulesEngine * engine, const char * config_path);
int  engine_set_rule_state(RulesEngine * engine, int rule_id, int enabled);
int  engine_inspect_packet(RulesEngine * engine, const Packet * pkt, const SessionEntry * session);
/* Fonctions de vérification des règles intégrées.*/
int  rule_check_syn_scan(const Packet * pkt, const SessionEntry * session, Alert * out_alert);
int  rule_check_dos_volume(const Packet * pkt, const SessionEntry * session, Alert * out_alert);
int  rule_check_dot10_ip(const Packet * pkt, const SessionEntry * session, Alert * out_alert);

#endif