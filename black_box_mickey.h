#ifndef BLACK_BOX_MICKEY_H
#define BLACK_BOX_MICKEY_H
#include "platform_types.h"

void getBlackBoxMickeyV2Info(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxMickeyV2Encryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

