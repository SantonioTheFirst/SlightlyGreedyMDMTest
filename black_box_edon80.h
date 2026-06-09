#ifndef BLACK_BOX_EDON80_H
#define BLACK_BOX_EDON80_H
#include "platform_types.h"

void getBlackBoxEdon80Info(int *, int *, int *, int *);
int blackBoxEdon80Encryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

