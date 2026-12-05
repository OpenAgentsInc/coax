/* Wasm32 reactor end-to-end selftest for the Coax Post-Quantum Bitcoin stack. */
#include <stdbool.h>
#include "pq_bitcoin_wasm_gen.c"

__attribute__((export_name("pq_bitcoin_wasm_selftest")))
int pq_bitcoin_wasm_selftest(void) {
  return (int)pq_e2e_selftest();
}
