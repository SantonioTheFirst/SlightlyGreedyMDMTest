#ifndef BLACK_BOX_RABBIT_H
#define BLACK_BOX_RABBIT_H
#include "platform_types.h"

void getBlackBoxRabbitInfo(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxRabbitEncryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

