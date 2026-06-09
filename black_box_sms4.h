#ifndef BLACK_BOX_SMS4_H
#define BLACK_BOX_SMS4_H
#include "platform_types.h"

void getBlackBoxSMS4Info(int *keySizeInBytes, int *ivSizeInBytes, int *suppressedBytes, int *implicitBlockSizeInBytes);
int blackBoxSMS4Encryption(const BYTE *key, const BYTE *iv, const BYTE *inBuf, unsigned int numInputBytes, BYTE *outBuf, unsigned int numOutputBytes, int withInitRoundOutput);

#endif

