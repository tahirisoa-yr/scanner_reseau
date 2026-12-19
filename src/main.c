#include "discover.h"
#include "portscan.h"
#include "utils.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    OUTPUT_TEXT = 0,
    OUTPUT_CSV = 1
} output_format_t;

typedef struct {
    const char *target_spec;
    const char *discover_spec;
    const char *ports_spec;
    const char *output_path;
    int timeout_ms;
    int show_help;
    int verbose;
    output_format_t format;
} options_t;

static void options_init(options_t *opt) {
    opt->target_spec = NULL;
    opt->discover_spec = NULL;
    opt->ports_spec = NULL;
    opt->output_path = NULL;
    opt->timeout_ms = 500;
    opt->show_help = 0;
    opt->verbose = 0;
    opt->format = OUTPUT_TEXT;
}

static int parse_args(int argc, char **argv, options_t *opt) {
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            opt->show_help = 1;
        } else if (strcmp(arg, "--target") == 0) {
            if (i + 1 >= argc) return -1;
            opt->target_spec = argv[++i];
        } else if (strcmp(arg, "--discover") == 0) {
            if (i + 1 >= argc) return -1;
            opt->discover_spec = argv[++i];
        } else if (strcmp(arg, "--ports") == 0) {
            if (i + 1 >= argc) return -1;
            opt->ports_spec = argv[++i];
        } else if (strcmp(arg, "--timeout") == 0) {
            if (i + 1 >= argc) return -1;
            if (parse_int(argv[++i], &opt->timeout_ms) != 0 || opt->timeout_ms <= 0 || opt->timeout_ms > 60000) {
                fprintf(stderr, "Erreur: --timeout doit être un entier entre 1 et 60000 (ms).\n");
                return -1;
            }
        } else if (strcmp(arg, "--output") == 0) {
            if (i + 1 >= argc) return -1;
            opt->output_path = argv[++i];
        } else if (strcmp(arg, "--verbose") == 0 || strcmp(arg, "-v") == 0) {
            opt->verbose = 1;
        } else if (strcmp(arg, "--format") == 0) {
            if (i + 1 >= argc) return -1;
            const char *fmt = argv[++i];
            if (strcmp(fmt, "text") == 0) {
                opt->format = OUTPUT_TEXT;
            } else if (strcmp(fmt, "csv") == 0) {
                opt->format = OUTPUT_CSV;
            } else {
                fprintf(stderr, "Erreur: --format doit être 'text' ou 'csv'.\n");
                return -1;
            }
        } else {
            fprintf(stderr, "Option inconnue: %s\n", arg);
            return -1;
        }
    }
    return 0;
}

static int run_discovery(const char *spec, int timeout_ms, int verbose, output_format_t format, FILE *out) {
    str_list_t targets;
    str_list_init(&targets);

    if (parse_target_spec(spec, &targets) != 0) {
        fprintf(stderr, "Erreur: cible de découverte invalide: %s\n", spec);
        str_list_free(&targets);
        return 1;
    }

    if (format != OUTPUT_CSV) {
        fprintf(out, "=== Découverte d'hôtes ===\n");
        fprintf(out, "Cible: %s\n", spec);
        fprintf(out, "Hôtes à tester: %zu\n", targets.count);
        fprintf(out, "Timeout: %d ms\n\n", timeout_ms);
    }

    long long start_ms = now_ms();
    int up = 0;

    for (size_t i = 0; i < targets.count; i++) {
        const char *ip = targets.items[i];
        if (verbose) {
            fprintf(stderr, "[*] Test de l'hôte %s (%zu/%zu)\n", ip, i + 1, targets.count);
        }
        host_status_t st = discover_host(ip, timeout_ms);
        if (st == HOST_UP) {
            up++;
            if (format == OUTPUT_CSV) {
                fprintf(out, "discover,%s,,,up\n", ip);
            } else {
                fprintf(out, "[UP]   %s\n", ip);
            }
        } else {
            if (format == OUTPUT_CSV) {
                if (verbose) fprintf(out, "discover,%s,,,down\n", ip);
            } else if (verbose) {
                fprintf(out, "[DOWN] %s\n", ip);
            }
        }
    }

    long long elapsed_ms = now_ms() - start_ms;

    if (format != OUTPUT_CSV) {
        fprintf(out, "\nRésultat: %d hôte(s) actif(s) sur %zu testé(s).\n", up, targets.count);
        fprintf(out, "Durée: %lld ms\n", elapsed_ms);
    } else {
        fprintf(stderr, "Résultat: %d hôte(s) actif(s) sur %zu testé(s). Durée: %lld ms\n",
                up, targets.count, elapsed_ms);
    }

    str_list_free(&targets);
    return 0;
}

static int run_port_scan(const char *spec, const char *ports_spec, int timeout_ms, int verbose,
                         output_format_t format, FILE *out) {
    str_list_t targets;
    int_list_t ports;
    str_list_init(&targets);
    int_list_init(&ports);

    if (parse_target_spec(spec, &targets) != 0) {
        fprintf(stderr, "Erreur: cible invalide: %s\n", spec);
        str_list_free(&targets);
        int_list_free(&ports);
        return 1;
    }
    if (parse_port_spec(ports_spec, &ports) != 0) {
        fprintf(stderr, "Erreur: spécification de ports invalide: %s\n", ports_spec);
        str_list_free(&targets);
        int_list_free(&ports);
        return 1;
    }

    if (format != OUTPUT_CSV) {
        fprintf(out, "=== Scan de ports TCP ===\n");
        fprintf(out, "Cible(s): %s (%zu hôte(s))\n", spec, targets.count);
        fprintf(out, "Ports: %s (%zu port(s))\n", ports_spec, ports.count);
        fprintf(out, "Timeout: %d ms\n", timeout_ms);
        fprintf(out, "Avertissement: scan à effectuer uniquement sur un réseau autorisé.\n\n");
    }

    long long start_ms = now_ms();

    for (size_t i = 0; i < targets.count; i++) {
        const char *ip = targets.items[i];
        int open_count = 0;
        int filtered_count = 0;

        if (verbose) {
            fprintf(stderr, "[*] Scan de %s (%zu/%zu)\n", ip, i + 1, targets.count);
        }

        if (format != OUTPUT_CSV) {
            fprintf(out, "--- Hôte: %s ---\n", ip);
        }

        for (size_t j = 0; j < ports.count; j++) {
            int port = ports.items[j];
            port_status_t st = scan_tcp_port(ip, port, timeout_ms);
            if (format == OUTPUT_CSV) {
                /* En CSV on exporte tous les résultats pour faciliter l'analyse. */
                fprintf(out, "portscan,%s,%d,tcp,%s\n", ip, port, port_status_name(st));
            } else if (st == PORT_OPEN) {
                fprintf(out, "  [OPEN]     %d/tcp\n", port);
            } else if (st == PORT_FILTERED) {
                /* On affiche les ports filtrés seulement si peu de ports sont scannés
                   pour éviter du bruit sur un gros scan. */
                if (ports.count <= 50) {
                    fprintf(out, "  [FILTERED] %d/tcp\n", port);
                }
            } else if (st == PORT_ERROR) {
                fprintf(out, "  [ERROR]    %d/tcp\n", port);
            } else if (verbose && ports.count <= 50) {
                fprintf(out, "  [CLOSED]   %d/tcp\n", port);
            }
            /* Les ports fermés ne sont pas affichés par défaut pour rester lisible. */

            if (st == PORT_OPEN) open_count++;
            if (st == PORT_FILTERED) filtered_count++;
        }

        if (format != OUTPUT_CSV) {
            if (open_count == 0) {
                fprintf(out, "  Aucun port ouvert détecté.\n");
            }
            fprintf(out, "  Résumé: %d ouvert(s), %d filtré(s)/timeout, %zu fermé(s)/autres.\n\n",
                    open_count, filtered_count,
                    ports.count - (size_t)open_count - (size_t)filtered_count);
        }
    }

    long long elapsed_ms = now_ms() - start_ms;
    if (format != OUTPUT_CSV) {
        fprintf(out, "Durée totale: %lld ms\n", elapsed_ms);
    } else {
        fprintf(stderr, "Durée totale: %lld ms\n", elapsed_ms);
    }

    str_list_free(&targets);
    int_list_free(&ports);
    return 0;
}

int main(int argc, char **argv) {
    options_t opt;
    options_init(&opt);

    if (argc <= 1) {
        print_usage(stdout, argv[0]);
        return 0;
    }

    if (parse_args(argc, argv, &opt) != 0) {
        fprintf(stderr, "\n");
        print_usage(stderr, argv[0]);
        return 1;
    }

    if (opt.show_help) {
        print_usage(stdout, argv[0]);
        return 0;
    }

    if (!opt.discover_spec && !opt.target_spec) {
        fprintf(stderr, "Erreur: vous devez spécifier --discover ou --target.\n\n");
        print_usage(stderr, argv[0]);
        return 1;
    }

    if (opt.target_spec && !opt.ports_spec) {
        fprintf(stderr, "Erreur: --target nécessite --ports (ex: --ports 22,80,443 ou --ports 1-1024).\n");
        return 1;
    }

    FILE *out = stdout;
    FILE *opened = NULL;
    if (opt.output_path) {
        opened = fopen(opt.output_path, "w");
        if (!opened) {
            perror("Erreur lors de l'ouverture du fichier de sortie");
            return 1;
        }
        out = opened;
    }

    int rc = 0;

    if (opt.format == OUTPUT_CSV) {
        fprintf(out, "type,ip,port,proto,status\n");
    }

    if (opt.discover_spec) {
        rc = run_discovery(opt.discover_spec, opt.timeout_ms, opt.verbose, opt.format, out);
        if (rc != 0) {
            if (opened) fclose(opened);
            return rc;
        }
        if (opt.target_spec && opt.format != OUTPUT_CSV) {
            fprintf(out, "\n");
        }
    }

    if (opt.target_spec) {
        rc = run_port_scan(opt.target_spec, opt.ports_spec, opt.timeout_ms, opt.verbose, opt.format, out);
    }

    if (opened) {
        fclose(opened);
        fprintf(stdout, "Résultats enregistrés dans: %s\n", opt.output_path);
    }

    return rc;
}
