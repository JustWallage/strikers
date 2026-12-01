// Phones as controllers: the game hosts a page on the LAN, and each phone that opens it becomes a
// player on the first free pad port (src/platform/phonepad.cpp).
//
// strikers.ini, [input]:
//   phonepad = 1        0 turns the server off
//   phonepad_port = 8099

#ifndef PORT_PHONEPAD_H
#define PORT_PHONEPAD_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Once a frame, after the synthetic input: starts the server on the first call, then hands every
// phone's latest pad to its port with PADSetVirtualStatus and clears ports phones gave up.
void PortPhonepadFrame(void);

// Nonzero while a phone holds `port` (0..3), so other virtual input leaves that port alone.
int PortPhonepadOwnsPort(unsigned int port);

// "http://<LAN address>:<port>/" while the server runs; 0 when it does not.
int PortPhonepadUrl(char* out, size_t size);

// How many ports phones hold.
int PortPhonepadPlayers(void);

#ifdef __cplusplus
}
#endif

#endif   // PORT_PHONEPAD_H
