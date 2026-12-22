#ifndef RAWHTTP_TUI_CONFIG_H
#define RAWHTTP_TUI_CONFIG_H

#include <stddef.h>

/*
 * Mode-configuration model for the TUI (ncurses-free, unit-testable).
 *
 * Each operating mode exposes a flat list of fields that mirror ONLY the
 * options the existing CLI already supports - no invented parameters. A field
 * carries its own kind, current value, defaults and (for required inputs)
 * validation metadata. The view layer renders this list; the exec layer reads
 * it back by field id to drive the existing library calls.
 */

typedef enum
{
    RH_MODE_NORMAL = 0,
    RH_MODE_RAW,
    RH_MODE_SMUGGLE,
    RH_MODE_CSD,
    RH_MODE_FUZZ,
    RH_MODE_SCAN,
    RH_MODE_H2,
    RH_MODE_H2SMUGGLE,
    RH_MODE_COUNT,
} rh_tui_mode_id;

/* Stable field identifiers, so the exec layer never depends on list order. */
typedef enum
{
    RH_F_URL = 1, RH_F_METHOD, RH_F_HEADERS, RH_F_BODY, RH_F_DATAFILE,
    RH_F_TIMEOUT, RH_F_PROXY, RH_F_OUTPUT, RH_F_INSECURE,
    RH_F_TARGET, RH_F_RAWFILE, RH_F_RAW2, RH_F_CRLF, RH_F_TLS, RH_F_TIMING,
    RH_F_TECH, RH_F_PATH, RH_F_SMUGHOST, RH_F_SMUGGLED, RH_F_CL1, RH_F_CL2,
    RH_F_TEOBFS, RH_F_PROBE, RH_F_PROBEPATH, RH_F_PAUSE, RH_F_PAUSEAT,
    RH_F_FUZZFILE, RH_F_MARKER,
    RH_F_SCANFILE, RH_F_CONC,
    RH_F_H2C, RH_F_H2TECH,
} rh_tui_field_id;

typedef enum
{
    RH_FLD_TEXT = 0,  /* free text                                   */
    RH_FLD_FILE,      /* path (validated as text; existence not checked here) */
    RH_FLD_NUMBER,    /* decimal; empty allowed only if !required    */
    RH_FLD_CHOICE,    /* one of `choices` (cycled h/l/Enter)          */
    RH_FLD_TOGGLE,    /* 0/1                                          */
    RH_FLD_MULTILINE, /* multi-line text, edited on the composer screen */
} rh_fld_kind;

#define RH_TUI_VAL_MAX 2048
#define RH_TUI_MAX_FIELDS 16

typedef struct
{
    rh_tui_field_id id;
    const char *label;
    rh_fld_kind kind;
    char value[RH_TUI_VAL_MAX];        /* TEXT/FILE/NUMBER: the string value */
    int choice;                        /* CHOICE: index into choices; TOGGLE: 0/1 */
    const char *const *choices;        /* NULL-terminated, CHOICE only */
    int required;                      /* non-empty required (TEXT/FILE/NUMBER) */
    const char *hint;                  /* short usage hint for the status line */
} rh_tui_field;

typedef struct
{
    rh_tui_mode_id mode;
    rh_tui_field fields[RH_TUI_MAX_FIELDS];
    size_t field_count;
} rh_tui_config;

/* Human label for a mode (menu + results header). */
const char *rh_tui_mode_name(rh_tui_mode_id mode);
/* One-line description shown on the menu. */
const char *rh_tui_mode_desc(rh_tui_mode_id mode);

/* Populate *cfg with the field set + CLI defaults for `mode`. */
void rh_tui_config_init(rh_tui_config *cfg, rh_tui_mode_id mode);

/* Find a field by id, or NULL. */
rh_tui_field *rh_tui_config_find(rh_tui_config *cfg, rh_tui_field_id id);
const rh_tui_field *rh_tui_config_find_c(const rh_tui_config *cfg, rh_tui_field_id id);

/*
 * Validate required inputs and value formats for the configured mode. Returns
 * 1 if ready to execute; on failure returns 0 and writes a human message into
 * errbuf (always NUL-terminated when errcap > 0).
 */
int rh_tui_config_validate(const rh_tui_config *cfg, char *errbuf, size_t errcap);

/* Number of choices in a CHOICE field (0 for other kinds). */
size_t rh_tui_field_choice_count(const rh_tui_field *f);

#endif /* RAWHTTP_TUI_CONFIG_H */
