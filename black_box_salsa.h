#ifndef BLACK_BOX_SALSA_H
#define BLACK_BOX_SALSA_H
#include "platform_types.h"

void getBlackBoxSalsa2012Info(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxSalsa2012Encryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

