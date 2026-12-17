#ifndef RAWHTTP_TUI_EXEC_H
#define RAWHTTP_TUI_EXEC_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#include "rawhttp_/buf.h"
#include "rawhttp_/socket.h"
#include "tui/tui_config.h"

/*
 * Execution bridge: turns a validated rh_tui_config into the existing library
 * calls, on a worker thread, writing results into a mutex-protected buffer the
 * ncurses main thread polls. No networking or protocol logic lives here - it
 * only orchestrates rh_client_request / rh_raw_* / rh_smuggle_build /
 * rh_fuzz_* / rh_scan_run, exactly as the CLI does.
 */

typedef enum
{
    RH_LAYOUT_SPLIT = 0,  /* request | response panes (normal/raw/smuggle) */
    RH_LAYOUT_LOG,        /* single scrolling log (fuzz/scan)              */
} rh_tui_layout;

typedef struct
{
    pthread_mutex_t lock;

    int started;
    int done;             /* worker has finished (success or failure)      */
    int rc;               /* 0 = ok, non-zero = failure                    */

    rh_tui_layout layout;
    rh_buf request;       /* SPLIT: left-pane bytes (readable repr)        */
    rh_buf response;      /* SPLIT: right-pane bytes; LOG: whole log       */

    char status[256];     /* short status / error line (banner)            */
    char title[256];      /* results-screen title: "rawhttp | Mode | tgt" */

    /* Connection used, captured so the REQUEST window can be edited and the
     * edited bytes resent verbatim (Repeater-style) without a config trip.
     * can_resend is set only for the request/response (SPLIT) modes. */
    int      can_resend;
    char     resend_host[256];
    uint16_t resend_port;
    int      resend_tls;
    int      resend_insecure;
    int      resend_h2;    /* 1: the request pane is an H2 intent form, resend over h2 */
    int      resend_h2c;   /* h2 cleartext (prior-knowledge) rather than TLS+ALPN */
    rh_socket_config net;  /* timeout/proxy of the last run; reused by resend */
} rh_tui_result;

/* Zero/one-time init and teardown of the shared result object. */
int  rh_tui_result_init(rh_tui_result *r);
void rh_tui_result_free(rh_tui_result *r);

/*
 * Launch the worker for `cfg`. A private copy of cfg is taken, so the caller
 * may keep editing its own. Returns 0 on success (thread started), non-zero if
 * the thread could not be created. On success the caller must later call
 * rh_tui_exec_join().
 */
int  rh_tui_exec_start(rh_tui_result *r, const rh_tui_config *cfg, pthread_t *out_thread);
void rh_tui_exec_join(pthread_t thread);

/*
 * Resend arbitrary (user-edited) request bytes verbatim to the connection
 * captured in *r (resend_host/port/tls/insecure), replacing the response
 * buffer. The request buffer is left as-is (the edited bytes the caller is
 * showing). A private copy of bytes[0..len) is taken. Requires r->can_resend.
 * Returns 0 if the worker started, non-zero otherwise.
 */
int  rh_tui_exec_resend(rh_tui_result *r, const void *bytes, size_t len, pthread_t *out_thread);

/*
 * Resend an edited HTTP/2 request. `text` is the editable intent form shown in
 * the request pane (see tui_edit.h); it is parsed back into a request and sent
 * over a fresh h2 connection to the captured resend_host/port. Requires
 * r->can_resend && r->resend_h2. Returns 0 if the worker started.
 */
int  rh_tui_exec_resend_h2(rh_tui_result *r, const void *text, size_t len, pthread_t *out_thread);

/*
 * Render a byte-accurate, human-readable preview of the request the given
 * smuggle config (RH_MODE_SMUGGLE or RH_MODE_H2SMUGGLE) would send, into `out`
 * (this inits it). Used by the smuggle composer. Returns RH_OK, or an error
 * with a short reason in `err` (when errcap > 0) if the payload cannot build.
 */
rh_err rh_tui_smuggle_preview(const rh_tui_config *cfg, rh_buf *out, char *err, size_t errcap);

#endif /* RAWHTTP_TUI_EXEC_H */
