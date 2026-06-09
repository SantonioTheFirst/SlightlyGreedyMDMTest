#ifndef BLACK_BOX_SOSEMANUK_H
#define BLACK_BOX_SOSEMANUK_H
#include "platform_types.h"

void getBlackBoxSosemanukInfo(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxSosemanukEncryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

