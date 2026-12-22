#ifndef HIVE_CORE_H
#define HIVE_CORE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Compute optimal in-flight chunk window via Little's Law / BDP:
 *   ceil((throughput_bytes_per_sec * rtt_ms / 1000.0) / chunk_bytes)
 * clamped to [min_window, max_window].
 */
size_t hive_core_optimal_window(
    double throughput_bytes_per_sec,
    double rtt_ms,
    size_t chunk_bytes,
    size_t min_window,
    size_t max_window
);

#ifdef __cplusplus
}
#endif

#endif /* HIVE_CORE_H */
