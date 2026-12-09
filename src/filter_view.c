#include <stdio.h>
#include <string.h>
#include <SDL2/SDL.h>
#include <SDL2/SDL2_gfxPrimitives.h>
#include "filter_view.h"

#define LARGEUR 1000
#define HAUTEUR 660
#define MAX_LIGNES 500
#define LONGUEUR 120
#define LIGNES_VISIBLES 30

#define FICHIER_WHITELIST "config/whitelist.conf"
#define FICHIER_BLACKLIST "config/blacklist.conf"
#define FICHIER_ALERTES   "alerts.json"

static char lignes[MAX_LIGNES][LONGUEUR];
static int  nb_lignes = 0;

static void charger_fichier(const char * chemin, const char * filtre) {
    FILE * fichier;
    char ligne[512];

    nb_lignes = 0;
    fichier = fopen(chemin, "r");
    if (fichier == NULL) {
        return;
    }

    while (fgets(ligne, sizeof(ligne), fichier) != NULL && nb_lignes < MAX_LIGNES) {
        if (ligne[0] == '#' || ligne[0] == '\n') {
            continue;
        }
        if (filtre != NULL && strstr(ligne, filtre) == NULL) {
            continue;
        }
        ligne[strcspn(ligne, "\n")] = '\0';
        snprintf(lignes[nb_lignes], LONGUEUR, "%.119s", ligne);
        nb_lignes++;
    }
    fclose(fichier);
}

static void dessiner(SDL_Renderer * ecran, int onglet, const char * nom_gravite, int debut) {
    char titre[200];
    const char * nom_onglet = "ALERTES";
    int i;
    int y;

    if (onglet == 1) {
        nom_onglet = "WHITELIST";
    } else if (onglet == 2) {
        nom_onglet = "BLACKLIST";
    }

    SDL_SetRenderDrawColor(ecran, 24, 27, 34, 255);
    SDL_RenderClear(ecran);

    boxRGBA(ecran, 0, 0, LARGEUR, 48, 36, 42, 54, 255);
    lineRGBA(ecran, 0, 48, LARGEUR, 48, 80, 140, 220, 255);
    snprintf(titre, sizeof(titre), "FILTRE : %s | gravite : %s | %d ligne(s)",
             nom_onglet, nom_gravite, nb_lignes);
    stringRGBA(ecran, 20, 14, titre, 240, 245, 255, 255);
    stringRGBA(ecran, 20, 32, "[W] Whitelist  [B] Blacklist  [A] Alertes  [S] Gravite  [HAUT/BAS] Defiler  [ECHAP] Quitter",
               140, 200, 255, 255);

    if (nb_lignes == 0) {
        stringRGBA(ecran, 380, 300, "Aucune ligne a afficher.", 160, 165, 175, 255);
    }

    for (i = 0; i < LIGNES_VISIBLES && debut + i < nb_lignes; i++) {
        y = 70 + i * 18;
        /* Une alerte CRITICAL est affichee en rouge, le reste en blanc. */
        if (onglet == 3 && strstr(lignes[debut + i], "\"CRITICAL\"") != NULL) {
            stringRGBA(ecran, 20, y, lignes[debut + i], 239, 83, 80, 255);
        } else {
            stringRGBA(ecran, 20, y, lignes[debut + i], 220, 225, 235, 255);
        }
    }

    SDL_RenderPresent(ecran);
}

void graph_show_filter_view(void) {
    SDL_Window * fenetre = NULL;
    SDL_Renderer * ecran = NULL;
    SDL_Event event;
    int touche;
    int onglet = 3;
    int gravite = 0;
    int debut = 0;
    int ouvert = 1;
    int recharger = 1;
    const char * filtres[4] = { NULL, "\"INFO\"", "\"WARNING\"", "\"CRITICAL\"" };
    const char * noms[4]    = { "TOUTES", "INFO", "WARNING", "CRITICAL" };

    if (SDL_Init(SDL_INIT_VIDEO) != 0) {
        fprintf(stderr, "Error in SDL_Init : %s\n", SDL_GetError());
        return;
    }
    if (SDL_CreateWindowAndRenderer(LARGEUR, HAUTEUR, SDL_WINDOW_SHOWN, &fenetre, &ecran) != 0) {
        fprintf(stderr, "Error in SDL_CreateWindowAndRenderer : %s\n", SDL_GetError());
        SDL_Quit();
        return;
    }
    SDL_SetWindowTitle(fenetre, "ESGI Mini-EDR - Filtre Whitelist / Blacklist / Alertes");

    while (ouvert) {
        while (SDL_PollEvent(&event)) {
            if (event.type == SDL_QUIT) {
                ouvert = 0;
            } else if (event.type == SDL_KEYDOWN) {
                touche = event.key.keysym.sym;
                if (touche == SDLK_ESCAPE) {
                    ouvert = 0;
                } else if (touche == SDLK_w) {
                    onglet = 1;
                    recharger = 1;
                } else if (touche == SDLK_b) {
                    onglet = 2;
                    recharger = 1;
                } else if (touche == SDLK_a) {
                    onglet = 3;
                    recharger = 1;
                } else if (touche == SDLK_s) {
                    gravite = (gravite + 1) % 4;
                    recharger = 1;
                } else if (touche == SDLK_UP) {
                    debut--;
                } else if (touche == SDLK_DOWN) {
                    debut++;
                }
            }
        }

        if (recharger) {
            if (onglet == 1) {
                charger_fichier(FICHIER_WHITELIST, NULL);
            } else if (onglet == 2) {
                charger_fichier(FICHIER_BLACKLIST, NULL);
            } else {
                charger_fichier(FICHIER_ALERTES, filtres[gravite]);
            }
            debut = 0;
            recharger = 0;
        }

        if (debut > nb_lignes - LIGNES_VISIBLES) {
            debut = nb_lignes - LIGNES_VISIBLES;
        }
        if (debut < 0) {
            debut = 0;
        }

        dessiner(ecran, onglet, noms[gravite], debut);
        SDL_Delay(1000 / 60);
    }

    SDL_DestroyRenderer(ecran);
    SDL_DestroyWindow(fenetre);
    SDL_Quit();
}