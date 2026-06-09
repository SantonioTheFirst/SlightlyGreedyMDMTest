#ifndef BLACK_BOX_CAMELLIA_H
#define BLACK_BOX_CAMELLIA_H
#include "platform_types.h"

void getBlackBoxCamelliaInfo(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxCamelliaEncryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

