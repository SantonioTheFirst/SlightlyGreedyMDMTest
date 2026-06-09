#ifndef BLACK_BOX_SEED_H
#define BLACK_BOX_SEED_H
#include "platform_types.h"

void getBlackBoxSEEDInfo(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxSEEDEncryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif
