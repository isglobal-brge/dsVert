#ifndef DS_VERT_SOFTSPOKEN_BRIDGE_H
#define DS_VERT_SOFTSPOKEN_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
void* ds_soft_new(int sender, const uint8_t* bases, const uint8_t* delta, const uint8_t* seed);
int ds_soft_start(void*, size_t count, const uint8_t* choices);
int ds_soft_in(void*, const uint8_t*, size_t);
int ds_soft_out(void*, const uint8_t**, size_t*);
int ds_soft_result(void*, const uint8_t**, size_t*);
void ds_soft_delete(void*);
#ifdef __cplusplus
}
#endif
#endif
