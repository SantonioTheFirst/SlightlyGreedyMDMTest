#ifndef BLACK_BOX_HC256_H
#define BLACK_BOX_HC256_H
#include "platform_types.h"

void getBlackBoxHC256Info(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxHC256Encryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

