#ifndef BITTWIDDLING_H
#define BITTWIDDLING_H
#include "platform_types.h"

int isPowerOfTwo(UINT64 v);
unsigned int lg(UINT64 v);

unsigned int weight(UINT64 v);
unsigned int bufWeight(const BYTE *buf, int n);

int numInitialZeroBits(const BYTE *buf, int numBytes);
int numInitialZeroBitsByBlocks(const BYTE *buf, int numBytes, int blockSize);

int getBufBit(const BYTE *buf, int bit);
void setBufBit(BYTE *buf, int bit, int value);
void flipBufBit(BYTE *buf, int bit);

#endif

