#ifndef BLACK_BOX_LATEX_GRAPH_WRITER_H
#define BLACK_BOX_LATEX_GRAPH_WRITER_H
#include <stdio.h>
#include "black_box_ciphers.h"

typedef struct {
  int bit;
  int numZeroRounds;
} MaxtermCoordinate;

void writeLatexMaxtermPlot(FILE *logFile, bbCipher cipher, int numMaxtermCoords, MaxtermCoordinate *mc, int bitspaceSize);

#endif

