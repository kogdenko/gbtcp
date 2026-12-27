// SPDX-License-Identifier: LGPL-2.1-only

#include <inttypes.h>
#include <stdarg.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/api.h>
#include <gbtcp/common/api_json.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/vector.h>

// protobuf-c has no JSON support of its own, but every generated message
// carries a full ProtobufCMessageDescriptor - field names, types, labels and
// member offsets - which is enough to walk any message generically. That
// keeps this one printer for every message type, with no extra dependency.
//
// Two deliberate deviations from the canonical protobuf JSON mapping, both
// for readability in a log line: bytes come out as lowercase hex rather than
// base64, and 64-bit integers as numbers rather than strings.

#define GT_PB_JSON_DEPTH_MAX 8

struct gt_pb_json {
	struct gt_allocator *pj_allocator;
	char *pj_str;
};

static void gt_pb_json_add_message(struct gt_pb_json *pj,
				   const ProtobufCMessage *msg, int depth);

static void gt_pb_json_printf(struct gt_pb_json *pj, const char *format, ...)
	__attribute__((format(printf, 2, 3)));

// Every append here ignores failure: gt_str_vprintf() truncates rather than
// failing outright, and a truncated debug line beats unwinding the walk.
static void
gt_pb_json_printf(struct gt_pb_json *pj, const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	gt_str_vprintf(pj->pj_allocator, &pj->pj_str, format, ap);
	va_end(ap);
}

static void
gt_pb_json_add_char(struct gt_pb_json *pj, char ch)
{
	gt_str_addchar(pj->pj_allocator, &pj->pj_str, ch);
}

static void
gt_pb_json_add_string(struct gt_pb_json *pj, const char *s)
{
	const char *p;

	gt_pb_json_add_char(pj, '"');
	for (p = s; *p != '\0'; ++p) {
		switch (*p) {
		case '"':
			gt_pb_json_printf(pj, "\\\"");
			break;

		case '\\':
			gt_pb_json_printf(pj, "\\\\");
			break;

		case '\n':
			gt_pb_json_printf(pj, "\\n");
			break;

		case '\r':
			gt_pb_json_printf(pj, "\\r");
			break;

		case '\t':
			gt_pb_json_printf(pj, "\\t");
			break;

		default:
			if ((u8)*p < 0x20) {
				gt_pb_json_printf(pj, "\\u%04x", (u8)*p);
			} else {
				gt_pb_json_add_char(pj, *p);
			}
			break;
		}
	}
	gt_pb_json_add_char(pj, '"');
}

// Stride of one element of a repeated field, which the descriptor gives only
// as a type - the generated array is a flat C array of these.
static unsigned long
gt_pb_sizeof(ProtobufCType type)
{
	switch (type) {
	case PROTOBUF_C_TYPE_INT32:
	case PROTOBUF_C_TYPE_SINT32:
	case PROTOBUF_C_TYPE_SFIXED32:
	case PROTOBUF_C_TYPE_UINT32:
	case PROTOBUF_C_TYPE_FIXED32:
	case PROTOBUF_C_TYPE_ENUM:
		return 4;

	case PROTOBUF_C_TYPE_INT64:
	case PROTOBUF_C_TYPE_SINT64:
	case PROTOBUF_C_TYPE_SFIXED64:
	case PROTOBUF_C_TYPE_UINT64:
	case PROTOBUF_C_TYPE_FIXED64:
		return 8;

	case PROTOBUF_C_TYPE_FLOAT:
		return sizeof(float);

	case PROTOBUF_C_TYPE_DOUBLE:
		return sizeof(double);

	case PROTOBUF_C_TYPE_BOOL:
		return sizeof(protobuf_c_boolean);

	case PROTOBUF_C_TYPE_STRING:
	case PROTOBUF_C_TYPE_MESSAGE:
		return sizeof(void *);

	case PROTOBUF_C_TYPE_BYTES:
		return sizeof(ProtobufCBinaryData);
	}

	assert(0);
	return 0;
}

static void
gt_pb_json_add_value(struct gt_pb_json *pj, const ProtobufCFieldDescriptor *f,
		     const void *p, int depth)
{
	unsigned long i;
	const ProtobufCEnumValue *ev;
	const ProtobufCBinaryData *bd;

	switch (f->type) {
	case PROTOBUF_C_TYPE_INT32:
	case PROTOBUF_C_TYPE_SINT32:
	case PROTOBUF_C_TYPE_SFIXED32:
		gt_pb_json_printf(pj, "%d", *(const int32_t *)p);
		break;

	case PROTOBUF_C_TYPE_UINT32:
	case PROTOBUF_C_TYPE_FIXED32:
		gt_pb_json_printf(pj, "%u", *(const uint32_t *)p);
		break;

	case PROTOBUF_C_TYPE_INT64:
	case PROTOBUF_C_TYPE_SINT64:
	case PROTOBUF_C_TYPE_SFIXED64:
		gt_pb_json_printf(pj, "%" PRId64, *(const int64_t *)p);
		break;

	case PROTOBUF_C_TYPE_UINT64:
	case PROTOBUF_C_TYPE_FIXED64:
		gt_pb_json_printf(pj, "%" PRIu64, *(const uint64_t *)p);
		break;

	case PROTOBUF_C_TYPE_FLOAT:
		gt_pb_json_printf(pj, "%g", *(const float *)p);
		break;

	case PROTOBUF_C_TYPE_DOUBLE:
		gt_pb_json_printf(pj, "%g", *(const double *)p);
		break;

	case PROTOBUF_C_TYPE_BOOL:
		gt_pb_json_printf(pj, "%s",
				  *(const protobuf_c_boolean *)p ? "true" :
								   "false");
		break;

	case PROTOBUF_C_TYPE_ENUM:
		ev = protobuf_c_enum_descriptor_get_value(f->descriptor,
							  *(const int *)p);
		if (ev != NULL) {
			gt_pb_json_add_string(pj, ev->name);
		} else {
			gt_pb_json_printf(pj, "%d", *(const int *)p);
		}
		break;

	case PROTOBUF_C_TYPE_STRING:
		if (*(char *const *)p == NULL) {
			gt_pb_json_printf(pj, "null");
		} else {
			gt_pb_json_add_string(pj, *(char *const *)p);
		}
		break;

	case PROTOBUF_C_TYPE_BYTES:
		bd = p;
		gt_pb_json_add_char(pj, '"');
		for (i = 0; i < bd->len; ++i) {
			gt_pb_json_printf(pj, "%02x", bd->data[i]);
		}
		gt_pb_json_add_char(pj, '"');
		break;

	case PROTOBUF_C_TYPE_MESSAGE:
		gt_pb_json_add_message(pj, *(const ProtobufCMessage *const *)p,
				       depth + 1);
		break;
	}
}

static int
gt_pb_field_is_set(const ProtobufCMessage *msg,
		   const ProtobufCFieldDescriptor *f)
{
	const void *member, *quantifier;

	member = (const u8 *)msg + f->offset;
	quantifier = (const u8 *)msg + f->quantifier_offset;

	// For a oneof member the quantifier is the case field, shared by every
	// member of the group: at most one of them matches
	if (GT_FLAG_ISSET(f->flags, PROTOBUF_C_FIELD_FLAG_ONEOF)) {
		return *(const uint32_t *)quantifier == f->id;
	}

	switch (f->label) {
	case PROTOBUF_C_LABEL_REPEATED:
		return *(const size_t *)quantifier != 0;

	case PROTOBUF_C_LABEL_OPTIONAL:
		// String and submessage carry their presence in the pointer
		// itself; everything else (bytes included) gets a has_ flag
		if (f->type == PROTOBUF_C_TYPE_STRING ||
		    f->type == PROTOBUF_C_TYPE_MESSAGE) {
			return *(void *const *)member != NULL;
		}
		return *(const protobuf_c_boolean *)quantifier;

	default:
		// REQUIRED, and proto3 singular (LABEL_NONE), which has no
		// presence to test - a scalar is always rendered, a submessage
		// only when it is there
		return f->type != PROTOBUF_C_TYPE_MESSAGE ||
		       *(void *const *)member != NULL;
	}
}

static void
gt_pb_json_add_message(struct gt_pb_json *pj, const ProtobufCMessage *msg,
		       int depth)
{
	int first;
	unsigned long i, j, n, szof;
	const u8 *elems;
	const ProtobufCFieldDescriptor *f;

	if (msg == NULL || msg->descriptor == NULL) {
		gt_pb_json_printf(pj, "null");
		return;
	}

	// Nothing generated by protoc recurses without bound, but the walk is
	// driven by data, so keep it from running away on a corrupt message
	if (depth >= GT_PB_JSON_DEPTH_MAX) {
		gt_pb_json_printf(pj, "\"...\"");
		return;
	}

	gt_pb_json_add_char(pj, '{');

	first = 1;
	for (i = 0; i < msg->descriptor->n_fields; ++i) {
		f = msg->descriptor->fields + i;

		if (!gt_pb_field_is_set(msg, f)) {
			continue;
		}

		if (!first) {
			gt_pb_json_add_char(pj, ',');
		}
		first = 0;

		gt_pb_json_add_string(pj, f->name);
		gt_pb_json_add_char(pj, ':');

		if (f->label != PROTOBUF_C_LABEL_REPEATED) {
			gt_pb_json_add_value(pj, f, (const u8 *)msg + f->offset,
					     depth);
			continue;
		}

		n = *(const size_t *)((const u8 *)msg + f->quantifier_offset);
		elems = *(const u8 *const *)((const u8 *)msg + f->offset);
		szof = gt_pb_sizeof(f->type);

		gt_pb_json_add_char(pj, '[');
		for (j = 0; j < n; ++j) {
			if (j) {
				gt_pb_json_add_char(pj, ',');
			}
			gt_pb_json_add_value(pj, f, elems + j * szof, depth);
		}
		gt_pb_json_add_char(pj, ']');
	}

	gt_pb_json_add_char(pj, '}');
}

char *
gt__pb_to_json(struct gt_allocator *alc, const ProtobufCMessage *msg)
{
	struct gt_pb_json pj;

	pj.pj_allocator = alc;
	pj.pj_str = NULL;

	gt_pb_json_add_message(&pj, msg, 0);

	return pj.pj_str;
}

void
gt_api_log_message(struct gt_api_conn *cp, const char *what,
		   const ProtobufCMessage *msg)
{
	char *json;
	struct gt_allocator *a;
	struct gt_logger *logger;

	logger = cp->cn_logger;

	// Render only when the line is actually going somewhere
	if (!gt_logger_is_enabled(logger, LOG_DEBUG)) {
		return;
	}

	a = cp->cn_pbc_allocator.our_allocator;

	json = gt__pb_to_json(a, msg);
	if (json != NULL) {
		gt_logger_debug(logger, "%s; fd=%d, name=%s, msg=%s", what,
				cp->cn_fd, msg->descriptor->name, json);
		gt_str_free(a, json);
	}
}
