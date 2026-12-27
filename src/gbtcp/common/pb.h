// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_PB_H
#define GBTCP_COMMON_PB_H

#include <protobuf-c/protobuf-c.h>

// Forward declares a protoc-c generated message type for headers, that don't
// include *.pb-c.h: GT_PB_TYPEDEF(Gt__Foo) gives Gt__Foo_t, the same type as
// the generated Gt__Foo. protoc-c < 1.4 names the structs with a leading
// underscore (typedef struct _Gt__Foo Gt__Foo), 1.4.0+ drops it
#if PROTOBUF_C_VERSION_NUMBER >= 1004000
#define GT_PB_TYPEDEF(name) typedef struct name name##_t
#else
#define GT_PB_TYPEDEF(name) typedef struct _##name name##_t
#endif

#endif // GBTCP_COMMON_PB_H
