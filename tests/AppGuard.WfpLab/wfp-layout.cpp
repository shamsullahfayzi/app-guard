#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <stddef.h>
static_assert(sizeof(FWP_BYTE_BLOB) == 16 && offsetof(FWP_BYTE_BLOB, data) == 8);
static_assert(sizeof(FWP_VALUE0) == 16 && offsetof(FWP_VALUE0, byteBlob) == 8);
static_assert(sizeof(FWP_CONDITION_VALUE0) == 16 && offsetof(FWP_CONDITION_VALUE0, byteBlob) == 8);
static_assert(sizeof(FWPM_PROVIDER0) == 64 && offsetof(FWPM_PROVIDER0, serviceName) == 56);
static_assert(sizeof(FWPM_SUBLAYER0) == 72 && offsetof(FWPM_SUBLAYER0, weight) == 64);
static_assert(sizeof(FWPM_FILTER_CONDITION0) == 40 && offsetof(FWPM_FILTER_CONDITION0, conditionValue) == 24);
static_assert(sizeof(FWPM_ACTION0) == 20 && offsetof(FWPM_ACTION0, filterType) == 4);
static_assert(sizeof(FWPM_FILTER0) == 200 && offsetof(FWPM_FILTER0, filterCondition) == 120);
static_assert(offsetof(FWPM_FILTER0, rawContext) == 152 && offsetof(FWPM_FILTER0, effectiveWeight) == 184);
static_assert(FWP_BYTE_BLOB_TYPE == 12 && FWP_ACTION_BLOCK == 0x1001 && FWPM_TXN_READ_ONLY == 1);
