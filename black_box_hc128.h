#ifndef BLACK_BOX_HC128_H
#define BLACK_BOX_HC128_H
#include "platform_types.h"

void getBlackBoxHC128Info(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxHC128Encryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

