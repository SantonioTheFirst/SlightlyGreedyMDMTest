#ifndef FILL_UTILS_H
#define FILL_UTILS_H
#include "platform_types.h"

#define FILL_ZEROS    0
#define FILL_ONES     1
#define FILL_RANDOM   2
#define FILL_COPY     3

void bufFill(BYTE *buf, int fill, int numBytes);

#endif
