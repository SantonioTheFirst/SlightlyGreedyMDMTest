/*
 * Copyright (c) Paul Stankovski
 * Free for all non-commercial use unless this directive conflicts with
 * other applicable copyright statement(s), patent holders, laws or such.
 */
#include "cpuid.h"

UINT64(*const cpuid)(void)=(UINT64(*const)(void))"\x0f\xa2\xc3";

#if 0 /* example of usage */
#include <stdio.h>
void testCpuid(void) {
  UINT64 id = cpuid();
  printf("CPUID test\n\n");
  printf("cpuid = %Ld\n", id);
}
#endif

