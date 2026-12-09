#ifndef SECURE_LINK_H
#define SECURE_LINK_H
#include <stdint.h>
#include "vendor/aes.h"

/* Experimental fixed-pair link. Both endpoints need the same unique key.
 * All wire fields are explicitly encoded. Never transmit this structure. */
#define SL_PACKET_SIZE 32
#define SL_PAYLOAD_SIZE 15
#define SL_HELLO 0xA0
#define SL_WELCOME 0xA1
#define SL_CONTROL 0xA2
#define SL_TELEMETRY 0xA3
typedef struct {
    struct AES_ctx aes;
    uint32_t local_boot, remote_boot, drone_boot;
    uint32_t tx_sequence, rx_sequence, telemetry_sequence;
    uint8_t bound, ready;
} SL_Context;

/* boot must be nonzero, persistent and NEVER reused with the same key. */
int SL_Init(SL_Context *s, const uint8_t key[16], uint32_t boot);
int SL_RemoteBuild(SL_Context *s, const uint8_t legacy_control[6], uint8_t out[32]);
/* Return 1 = authenticated control, 2 = welcome reply, 0 = reject.
 * stopped must mean STATE_STOP, NOT merely a low throttle. */
int SL_DroneReceive(SL_Context *s, const uint8_t in[32], int stopped,
                    uint8_t legacy_control[6], uint8_t reply[32]);
/* Telemetry is 15 explicit bytes; control sequence binds each response. */
int SL_DroneTelemetry(SL_Context *s, const uint8_t data[15], uint8_t out[32]);
/* Return 1 = authenticated telemetry; 2 = session established; 0 = reject. */
int SL_RemoteReceive(SL_Context *s, const uint8_t in[32], uint8_t data[15]);

/* Fixed-size CCM: 13-byte nonce, 9-byte AAD, 15-byte message, 8-byte tag.
 * Callers, not this primitive, enforce nonce uniqueness and replay rules. */
void SL_CCM_Seal(const struct AES_ctx *aes, const uint8_t nonce[13],
                 const uint8_t aad[9], const uint8_t plain[15], uint8_t out[23]);
int SL_CCM_Open(const struct AES_ctx *aes, const uint8_t nonce[13],
                const uint8_t aad[9], const uint8_t in[23], uint8_t plain[15]);
#endif
