// A QR Code for the phone pad's join URL (qr.cpp).

#ifndef PORT_PHONEPAD_QR_H
#define PORT_PHONEPAD_QR_H

#include <cstdint>

namespace phonepad
{

const int kQrSize = 29;   // version 3

// Encodes up to 42 bytes; `out[y][x]` is true for a dark module. `forceMask` 0..7 picks the mask,
// anything else picks the best one. False when the text is too long.
bool QrEncode(const char* text, int forceMask, bool out[kQrSize][kQrSize]);

}   // namespace phonepad

#endif   // PORT_PHONEPAD_QR_H
