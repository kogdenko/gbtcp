// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_API_JSON_H
#define GBTCP_COMMON_API_JSON_H

#include <protobuf-c/protobuf-c.h>

#include <gbtcp/common/subr.h>

struct gt_allocator;
struct gt_api_conn;

// Renders any protobuf-c message as JSON, from the reflection data every
// generated message carries - protobuf-c has no JSON support of its own.
// Returns a gt_str allocated from `alc`, to be released with gt_str_free(),
// or NULL if nothing could be allocated. Bytes come out as lowercase hex and
// enums as their value names.
char *gt__pb_to_json(struct gt_allocator *alc, const ProtobufCMessage *msg);

// Logs `msg` as JSON at LOG_DEBUG, tagged with `what` ("request", ...). Cheap
// when debug logging is off: the message is rendered only if the line will be
// emitted.
void gt_api_log_message(struct gt_api_conn *cp, const char *what,
			const ProtobufCMessage *msg);

#endif // GBTCP_COMMON_API_JSON_H
