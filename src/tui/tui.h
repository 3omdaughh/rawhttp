#ifndef RAWHTTP_TUI_H
#define RAWHTTP_TUI_H

/*
 * Interactive ncurses front-end for rawhttp. Entirely optional and additive:
 * the CLI is unchanged. Compiled only when RAWHTTP_TUI is defined (Makefile
 * default; `make TUI=0` omits it and the -lncurses dependency).
 *
 * rh_tui_run() initializes ncurses, drives the menu -> config -> results
 * screen flow, and always restores the terminal before returning. It refuses
 * to start (returning non-zero, with a message on stderr) when stdin/stdout is
 * not an interactive terminal. Returns 0 on a clean quit, non-zero on a setup
 * failure.
 */
int rh_tui_run(void);

#endif /* RAWHTTP_TUI_H */
