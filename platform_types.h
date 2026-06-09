#ifndef PLATFORM_TYPES_H
#define PLATFORM_TYPES_H

#ifdef __BORLANDC__

#define BYTE unsigned char

#define UINT16 unsigned short

#define UINT32 unsigned int
#define U32C(x) x

#define UINT64 unsigned __int64
#define U64C(x) x

#else

#define BYTE unsigned char

#define UINT16 unsigned short

#define UINT32 unsigned int
#define U32C(x) x##UL

#define UINT64 unsigned long long
#define U64C(x) x##ULL
#endif

#endif

