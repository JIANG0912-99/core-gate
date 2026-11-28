#ifndef krw_h
#define krw_h

#include "common.h"

#define CHAIN_WRITE_ZONE_ELEMENT_MIN_SIZE 0x20
#define EARLY_KRW_LENGTH 0x20  // 32

/* 失败即返回的 KRW 原语（不再有 while(1)） */
bool kwr_reset_fault(void);
int kwr_last_errno(void);

bool early_kread_checked(uint64_t where, void* read_buf, uint64_t size);
bool early_kread64_checked(uint64_t where, uint64_t* out);
bool early_kwrite64(uint64_t where, uint64_t what);
bool kread_length(uint64_t address, void* buffer, uint64_t size);
bool kwrite_length(uint64_t dst, void* src, uint64_t size);
bool kwrite_zone_element(uint64_t dst, void* src, uint64_t len);

/* 兼容旧调用点的便利版本（失败时返回 0，需配合 KRW_ALIVE() 判断） */
uint64_t early_kread64(uint64_t where);

#endif /* krw_h */
