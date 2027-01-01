#ifndef WAYMESH_MOBILE_H
#define WAYMESH_MOBILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    WAYMESH_STOPPED = 0,
    WAYMESH_STARTING = 1,
    WAYMESH_ONLINE = 2,
    WAYMESH_INVALID_PROFILE = -1,
    WAYMESH_INVALID_FD = -2,
    WAYMESH_ALREADY_RUNNING = -3,
    WAYMESH_START_FAILED = -4,
    WAYMESH_PROBE_FAILED = -5,
    WAYMESH_TUNNEL_FAILED = -6
};

/* Borrow fd and UTF-8 bytes only during the call. Rust duplicates fd and sets
 * O_NONBLOCK on the shared open file description. One raw IPv4 packet per
 * read/write, no prefix, MTU 1280. Returns 0 on acceptance or -1 through -4.
 * Check status for asynchronous startup. Stop before replacing any session. */
int32_t waymesh_start(int32_t fd, const uint8_t *json, size_t len);
int32_t waymesh_status(void);
void waymesh_stop(void);

#ifdef __cplusplus
}
#endif
#endif
