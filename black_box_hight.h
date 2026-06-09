#ifndef BLACK_BOX_HIGHT_H
#define BLACK_BOX_HIGHT_H
#include "platform_types.h"

void getBlackBoxHIGHTInfo(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxHIGHTEncryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

