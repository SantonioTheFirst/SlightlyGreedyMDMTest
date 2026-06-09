#ifndef BLACK_BOX_PRESENT_H
#define BLACK_BOX_PRESENT_H
#include "platform_types.h"

void getBlackBoxPRESENTInfo(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxPRESENTEncryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

