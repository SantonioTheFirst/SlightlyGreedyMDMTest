#ifndef RDTSC_H
#define RDTSC_H

#include "platform_types.h"

extern UINT64(*const rdtsc)(void);

/*#define TEST*/
#ifdef TEST
void testRdtsc(void);
#endif

#endif

