/*
 * Copyright (c) Paul Stankovski
 * Free for all non-commercial use unless this directive conflicts with
 * other applicable copyright statement(s), patent holders, laws or such.
 */
#include "memrnd.h"
#include "platform_types.h"
#include <stdlib.h> /* rand */

void *memrnd(void *dst, size_t n) {
  BYTE *p = (BYTE*)dst;
  while (n-- > 0)
    *p++ = (BYTE)(rand() & 0xFF);
  return dst;
}

