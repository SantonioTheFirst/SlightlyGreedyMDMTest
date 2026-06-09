#ifndef PRESS_ANY_KEY_H
#define PRESS_ANY_KEY_H

#ifdef _WIN32
#include <conio.h>
void pressAnyKey(void);
#define getch() _getch()
#else
void pressAnyKey(void);
void kbhit(void);
int getch(void);
#endif

#endif

