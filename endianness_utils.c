/*
 * Copyright (c) Paul Stankovski
 * Free for all non-commercial use unless this directive conflicts with
 * other applicable copyright statement(s), patent holders, laws or such.
 */
#include "endianness_utils.h"
#include "platform_types.h"

int littleEndianPlatform(void) {
 UINT32 u = 0x00000001L;
 return (int)(*((BYTE *)&(u)));
}

