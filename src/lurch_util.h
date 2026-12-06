#pragma once

#include "axc.h"
#include "jabber.h"

#define JABBER_PROTOCOL_ID "prpl-jabber"

#define PUBSUB_NODE_NAME "pubsub"
#define PUBSUB_XMLNS "http://jabber.org/protocol/pubsub" // see XEP-0060: Publish-Subscribe (https://xmpp.org/extensions/xep-0060.html)

// see https://www.ietf.org/rfc/rfc3920.txt
#define JABBER_MAX_LEN_NODE 1023
#define JABBER_MAX_LEN_DOMAIN 1023
#define JABBER_MAX_LEN_BARE JABBER_MAX_LEN_NODE + JABBER_MAX_LEN_DOMAIN + 1

#define LURCH_PREF_ROOT              "/plugins/core/lurch"
#define LURCH_PREF_AXC_LOGGING       LURCH_PREF_ROOT "/axc_logging"
#define LURCH_PREF_AXC_LOGGING_LEVEL LURCH_PREF_AXC_LOGGING "/level"

#define LURCH_DB_SUFFIX     "_db.sqlite"
#define LURCH_DB_NAME_OMEMO "omemo"
#define LURCH_DB_NAME_AXC   "axc"


/**
 * Creates and initializes the axc context.
 *
 * @param uname The username.
 * @param ctx_pp Will point to an initialized axc context on success.
 * @return 0 on success, negative on error.
 */
int lurch_util_axc_get_init_ctx(char * uname, axc_context ** ctx_pp);

/**
 * For some reason pidgin returns account names with a trailing "/".
 * This function removes it.
 * All other functions asking for the username assume the "/" is already stripped.
 * jabber_get_bare_jid returns null for some reason or other.
 *
 * @param uname The username.
 * @return A duplicated string with the trailing "/" removed. free() when done with it.
 */
char * lurch_util_uname_strip(const char * uname);

/**
 * Returns the db name, has to be g_free()d.
 *
 * @param uname The username.
 * @param which Either LURCH_DB_NAME_OMEMO or LURCH_DB_NAME_AXC
 * @return The path string. free() when done with it.
 */
char * lurch_util_uname_get_db_fn(const char * uname, const char * which);

/**
 * Creates a fingerprint which resembles the one displayed by Conversations etc.
 * Also useful for avoiding the smileys produced by ':d'...
 *
 * @param key_buf_p The buffer containing the public key data.
 * @return A newly allocated string which contains the fingerprint in printable format, or NULL. g_free() when done.
 */
char * lurch_util_fp_get_printable(axc_buf * key_buf_p);

/**
 * Log wrapper for AXC. This should only be needed internally, but it's not exactly a secret so it's exposed for unit testing.
 *
 * @param level	an AXC_LOG level
 * @param msg 	the log message
 * @param len	the length of the message
 * @param ctx_p	the axc context
 */
void lurch_util_axc_log_func(int level, const char * msg, size_t len, void * user_data);

/**
 * Publishes a PEP item by sending the IQ directly.
 * Use this instead of jabber_pep_publish(), which silently drops the item unless the server's own JID advertises PEP.
 * Many servers (e.g. Prosody 0.11+) only advertise it on the account's JID, as XEP-0163 specifies since version 1.2.
 * The server's answer is logged via the callback.
 *
 * @param js_p The JabberStream to send the IQ on.
 * @param publish_node_p The <publish> node. It is inserted into the IQ, which frees it, like with jabber_pep_publish().
 */
void lurch_util_pep_publish(JabberStream * js_p, xmlnode * publish_node_p);
