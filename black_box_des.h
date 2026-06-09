#ifndef BLACK_BOX_DES_H
#define BLACK_BOX_DES_H
#include "platform_types.h"

void getBlackBoxDESInfo(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxDESEncryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif
