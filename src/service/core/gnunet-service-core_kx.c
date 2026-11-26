/*
     This file is part of GNUnet.
     Copyright (C) 2009-2013, 2016, 2024-2026 GNUnet e.V.

     GNUnet is free software: you can redistribute it and/or modify it
     under the terms of the GNU Affero General Public License as published
     by the Free Software Foundation, either version 3 of the License,
     or (at your option) any later version.

     GNUnet is distributed in the hope that it will be useful, but
     WITHOUT ANY WARRANTY; without even the implied warranty of
     MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
     Affero General Public License for more details.

     You should have received a copy of the GNU Affero General Public License
     along with this program.  If not, see <http://www.gnu.org/licenses/>.

     SPDX-License-Identifier: AGPL3.0-or-later
 */

/**
 * TODO:
 *  - We need to implement a rekey (+ACK) that periodically rekeys.
 *  - We may want to reintroduce a heartbeat that needs to be ACKed. Maybe use / merge
 *    with KeyUpdate message. It already contains an update_requested field.
 *    Maybe rename to Heartbeat and add key_updated field to indicate a field update.
 *    That message then always MUST be Acked, if update_requested, then a Heartbeat is
 *    expected in response (w/o update_requested of course).
 */

/**
 * @file core/gnunet-service-core_kx.c
 * @brief code for managing the key exchange (SET_KEY, PING, PONG) with other
 * peers
 * @author Christian Grothoff, ch3
 */
#include "platform.h"
#include "gnunet_common.h"
#include "gnunet_util_lib.h"
#include "gnunet-service-core_kx.h"
#include "gnunet_transport_core_service.h"
#include "gnunet-service-core_sessions.h"
#include "gnunet-service-core.h"
#include "gnunet_constants.h"
#include "gnunet_protocols.h"
#include "gnunet_pils_service.h"

/**
 * Enable expensive (and possibly problematic for privacy!) logging of KX.
 */
#define DEBUG_KX 0

/**
 * Enable expensive logging of decryption failures.
 * Note that protocol violating peers may always cause those
 * en masse.
 */
#define DECRYPTION_FAILURES_LOG_LEVEL GNUNET_ERROR_TYPE_DEBUG

/**
 * Number of times we retransmit a handshake flight before giving up on it
 * and starting a fresh exchange.  With the exponential backoff of RFC 9147,
 * Section 5.8, the retransmissions go out 1, 3, 7, 15 and 31 seconds into
 * the flight; the flight is then abandoned one further interval after the
 * last of them, at 63s.
 *
 * Note that the give-up is observed by the *next* firing of @e resend_task,
 * which #schedule_resend() has already armed with the doubled delay -- so
 * the flight always outlasts its last retransmission by one interval, and
 * raising this by one costs far more than the interval it adds.
 */
#define RESEND_MAX_TRIES 5

/**
 * libsodium has very long symbol names
 */
#define AEAD_KEY_BYTES crypto_aead_xchacha20poly1305_ietf_KEYBYTES

/**
 * libsodium has very long symbol names
 */
#define AEAD_NONCE_BYTES crypto_aead_xchacha20poly1305_ietf_NPUBBYTES

/**
 * libsodium has very long symbol names
 */
#define AEAD_TAG_BYTES crypto_aead_xchacha20poly1305_ietf_ABYTES

/**
 * Initial handshake retransmission timer.  RFC 9147, Section 5.8:
 * "implementations SHOULD use an initial timer value of 1000 ms and double
 * the value at each retransmission, up to no less than 60 seconds."
 */
#define RESEND_TIMEOUT \
        GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 1)

/**
 * Ceiling for the handshake retransmission timer (RFC 9147, Section 5.8).
 */
#define RESEND_TIMEOUT_MAX \
        GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 60)

/**
 * Size of the per-epoch anti-replay window, in records.  RFC 9147,
 * Section 4.5.1: "The receiver SHOULD pick a window large enough to handle
 * any plausible reordering, which depends on the data rate."  One machine
 * word is the largest window we can check in constant time.
 */
#define REPLAY_WINDOW_SIZE 64

/**
 * How long we wait for the Ack to a heartbeat before sending another one.
 *
 * Every heartbeat is answered -- #handle_heartbeat() sends a
 * #GNUNET_MESSAGE_TYPE_CORE_ACK unconditionally -- so this is also how long
 * an association may go unconfirmed before we probe it again.
 */
#define HEARTBEAT_PROBE_FREQUENCY \
        GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 30)

/**
 * How many heartbeats in a row may go unanswered before we give up on the
 * association.  Together with #HEARTBEAT_PROBE_FREQUENCY this bounds how
 * long a dead association can look alive to us (90s).
 */
#define MAX_UNANSWERED_HEARTBEATS 3

/**
 * What is the minimum frequency for a HEARTBEAT message?
 */
#define MIN_HEARTBEAT_FREQUENCY \
        GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 5)

/**
 * How often do we send a heartbeat?
 */
#define HEARTBEAT_FREQUENCY \
        GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_HOURS, 12)

/**
 * Maximum number of epochs we keep on hand.
 * This implicitly defines the maximum age of
 * messages we accept from other peers, depending
 * on their rekey interval.
 */
#define MAX_EPOCHS 10

/**
 * How often do we rekey/switch to a new epoch?
 */
#define EPOCH_EXPIRATION \
        GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_HOURS, 12)

/**
 * What time difference do we tolerate?
 */
#define REKEY_TOLERANCE \
        GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_MINUTES, 5)

/**
 * Context string for the responder's ephemeral key signature (sig_R).
 * The signed content is 64 zero bytes || SIG_R_CONTEXT_STR || 0x00 ||
 * Transcript-Hash(T(pk_e)), the analogue of the server CertificateVerify of
 * TLS 1.3 (RFC 8446 §4.4.3).  See #sign_ephemeral.
 */
#define SIG_R_CONTEXT_STR "CAKE responder signed ephemeral"

/**
 * Context string for the initiator's ephemeral key signature (sig_I).
 * The signed content is 64 zero bytes || SIG_I_CONTEXT_STR || 0x00 ||
 * Transcript-Hash(T(finished_R)), the analogue of the client CertificateVerify
 * of TLS 1.3 (RFC 8446 §4.4.3).  See #sign_ephemeral.
 */
#define SIG_I_CONTEXT_STR "CAKE initiator signed ephemeral"

/**
 * String for expanding RHTS
 * (See https://lsd.gnunet.org/lsd0012/draft-schanzen-cake.html)
 */
#define R_HS_TRAFFIC_STR "r hs traffic"

/**
 * String for expanding IHTS
 * (See https://lsd.gnunet.org/lsd0012/draft-schanzen-cake.html)
 */
#define I_HS_TRAFFIC_STR "i hs traffic"

/**
 * String for expanding RATS
 * (See https://lsd.gnunet.org/lsd0012/draft-schanzen-cake.html)
 */
#define R_AP_TRAFFIC_STR "r ap traffic"

/**
 * String for expanding IATS
 * (See https://lsd.gnunet.org/lsd0012/draft-schanzen-cake.html)
 */
#define I_AP_TRAFFIC_STR "i ap traffic"

/**
 * String for expanding derived keys (Handshake and Early)
 * (See https://lsd.gnunet.org/lsd0012/draft-schanzen-cake.html)
 */
#define DERIVED_STR "derived"

/**
 * String for expanding fk_R used for ResponderFinished field
 * (See https://lsd.gnunet.org/lsd0012/draft-schanzen-cake.html)
 */
#define R_FINISHED_STR "r finished"

/**
 * String for expanding fk_I used for InitiatorFinished field
 * (See https://lsd.gnunet.org/lsd0012/draft-schanzen-cake.html)
 */
#define I_FINISHED_STR "i finished"

/**
 * Labeled expand label for CAKE
 */
#define CAKE_LABEL "cake10"

/**
 * String for expanding derived keys (Handshake and Early)
 * (See https://lsd.gnunet.org/lsd0012/draft-schanzen-cake.html)
 */
#define KEY_STR "key"

/**
 * String for expanding derived keys (Handshake and Early)
 * (See https://lsd.gnunet.org/lsd0012/draft-schanzen-cake.html)
 */
#define TRAFFIC_UPD_STR "traffic upd"

/**
 * String for expanding derived keys (Handshake and Early)
 * (See https://lsd.gnunet.org/lsd0012/draft-schanzen-cake.html)
 */
#define IV_STR "iv"


/**
 * Indicates whether a peer is in the initiating or receiving role.
 */
enum GSC_KX_Role
{
  /* Peer is supposed to initiate the key exchange */
  ROLE_INITIATOR = 0,

  /* Peer is supposed to wait for the key exchange */
  ROLE_RESPONDER = 1,
};


/**
 * Information about the status of a key exchange with another peer.
 */
struct GSC_KeyExchangeInfo
{
  /**
   * DLL.
   */
  struct GSC_KeyExchangeInfo *next;

  /**
   * DLL.
   */
  struct GSC_KeyExchangeInfo *prev;

  /**
   * Identity of the peer.
   */
  struct GNUNET_PeerIdentity peer;

  /**
   * Message queue for sending messages to @a peer.
   */
  struct GNUNET_MQ_Handle *mq;

  /**
   * Env for resending messages
   */
  struct GNUNET_MQ_Envelope *resend_env;

  /**
   * Our message stream tokenizer (for encrypted payload).
   */
  struct GNUNET_MessageStreamTokenizer *mst;

  /**
   * Own role in the key exchange. Are we supposed to initiate or receive the
   * handshake?
   */
  enum GSC_KX_Role role;

  /**
   * Our ephemeral X25519 private key for this handshake.  Fresh for every
   * exchange; erased in #cleanup_handshake_secrets().
   */
  struct GNUNET_CRYPTO_EcdhePrivateKey sk_e;

  /**
   * Our ephemeral X25519 public key for this handshake.
   */
  struct GNUNET_CRYPTO_EcdhePublicKey pk_e;

  /**
   * Hash over the entire InitiatorHello we are currently answering, or all
   * zeroes if there is none.  A retransmitted flight is byte-identical to
   * the one that was lost (#GNUNET_MQ_send_copy() of @e resend_env), so this
   * is what tells a retransmission apart from a genuinely new exchange.
   * Only meaningful while we are the responder.
   */
  struct GNUNET_HashCode ih_hash;

  /**
   * Hash over the entire ResponderHello we are currently answering, or all
   * zeroes if there is none.  Counterpart of @e ih_hash; only meaningful
   * while we are the initiator.
   */
  struct GNUNET_HashCode rh_hash;

  /**
   * The transcript hash context.
   * It is fed data from the handshake to be implicitly validated and used to
   * derive key material.
   */
  struct GNUNET_HashContext *transcript_hash_ctx;

  /**
   * HS - Handshake secret
   */
  struct GNUNET_ShortHashCode handshake_secret;

  /**
   * RHTS - Responder handshake secret
   * TODO
   */
  struct GNUNET_ShortHashCode rhts;

  /**
   * IHTS - Initiator handshake secret
   * TODO
   */
  struct GNUNET_ShortHashCode ihts;

  /**
   * Master secret key
   * TODO
   */
  struct GNUNET_ShortHashCode master_secret;

  /**
   * *ATS - our current application traffic secret by epoch
   */
  struct GNUNET_ShortHashCode current_ats;

  /**
   * *ATS - other peers application traffic secret by epoch
   */
  struct GNUNET_ShortHashCode their_ats[MAX_EPOCHS];

  /**
   * Our currently used epoch for sending.
   */
  uint64_t current_epoch;

  /**
   * Expiration time of our current epoch
   */
  struct GNUNET_TIME_Absolute current_epoch_expiration;

  /**
   * Highest seen (or used) epoch of
   * responder resp initiator..
   */
  uint64_t their_max_epoch;

  /**
   * Highest sequence number we have successfully deprotected in each
   * epoch; the right edge of that epoch's anti-replay window.
   * See RFC 9147, Section 4.5.1.
   */
  uint64_t replay_max[MAX_EPOCHS];

  /**
   * Anti-replay window for each epoch: bit @a k is set if the record with
   * sequence number `replay_max[i] - k' has been deprotected.  Bit 0 is
   * `replay_max[i]' itself.  See RFC 9147, Section 4.5.1.
   */
  uint64_t replay_bitmap[MAX_EPOCHS];

  /**
   * Our current sequence number
   */
  uint64_t current_sqn;

  /**
   * When should the session time out (if there are no Acks to HEARTBEATs)?
   */
  struct GNUNET_TIME_Absolute timeout;

  /**
   * Last time we notified monitors
   */
  struct GNUNET_TIME_Absolute last_notify_timeout;

  /**
   * Task for resending messages during handshake.
   */
  struct GNUNET_SCHEDULER_Task *resend_task;

  /**
   * How long to wait before the next retransmission of the handshake
   * message in @e resend_env.  Doubles with every retransmission, capped
   * at #RESEND_TIMEOUT_MAX.  See RFC 9147, Section 5.8.
   */
  struct GNUNET_TIME_Relative resend_delay;

  /**
   * Resend tries left
   */
  unsigned int resend_tries_left;

  /**
   * ID of task used for sending keep-alive pings.
   * TODO still needed?
   */
  struct GNUNET_SCHEDULER_Task *heartbeat_task;

  /**
   * Heartbeats sent since the last record we deprotected from this peer.
   * Reset by #update_timeout(); once it reaches
   * #MAX_UNANSWERED_HEARTBEATS the association is gone.
   */
  unsigned int heartbeats_unanswered;

  /**
   * #GNUNET_YES if this peer currently has excess bandwidth.
   * TODO still needed?
   */
  int has_excess_bandwidth;

  /**
   * #GNUNET_YES once application traffic keys are installed for this peer,
   * i.e. once we have an association in the sense of RFC 9147.
   *
   * This is deliberately *not* derived from @e status.  RFC 9147,
   * Section 5.11 requires that a peer which starts a new handshake over an
   * existing association does not destroy that association until it has
   * "demonstrated reachability [...] by completing a complete handshake
   * including delivering a verifiable Finished message" -- so a handshake
   * can be in flight while an association is up, and the record layer has
   * to keep deprotecting records for the old epoch throughout.  @e status
   * tracks the handshake, this tracks the association.
   */
  int association_up;

  /**
   * What is our connection state?
   */
  enum GNUNET_CORE_KxState status;

  /**
   * Peer class of the other peer
   * TODO still needed?
   */
  enum GNUNET_CORE_PeerClass class;

};

/**
 * Transport service.
 */
static struct GNUNET_TRANSPORT_CoreHandle *transport;

/**
 * DLL head.
 */
static struct GSC_KeyExchangeInfo *kx_head;

/**
 * DLL tail.
 */
static struct GSC_KeyExchangeInfo *kx_tail;

/**
 * Task scheduled for periodic re-generation (and thus rekeying) of our
 * ephemeral key.
 */
static struct GNUNET_SCHEDULER_Task *rekey_task;

/**
 * Notification context for broadcasting to monitors.
 */
static struct GNUNET_NotificationContext *nc;

/**
 * Our services info string TODO
 */
static char *my_services_info = "";

static void
buffer_clear (void *buf, size_t len)
{
#if HAVE_MEMSET_S
  memset_s (buf, len, 0, len);
#elif HAVE_EXPLICIT_BZERO
  explicit_bzero (buf, len);
#else
  volatile unsigned char *p = buf;
  while (len--)
    *p++ = 0;
#endif
}


static void
cleanup_handshake_secrets (struct GSC_KeyExchangeInfo *kx)
{
  buffer_clear (&kx->ihts,
                sizeof kx->ihts);
  buffer_clear (&kx->rhts,
                sizeof kx->rhts);
  buffer_clear (&kx->sk_e,
                sizeof kx->sk_e);
  buffer_clear (&kx->pk_e,
                sizeof kx->pk_e);
  buffer_clear (&kx->master_secret,
                sizeof kx->master_secret);
  buffer_clear (&kx->handshake_secret,
                sizeof kx->handshake_secret);
}


/**
 * Forget the anti-replay window of @a epoch.  Called when the key material
 * behind that slot of the epoch ring is replaced, either by a new
 * association or by advancing past it, so that a sequence number is never
 * checked against a window belonging to a different key.
 *
 * @param kx key exchange to update
 * @param epoch epoch whose window to clear
 */
static void
replay_reset (struct GSC_KeyExchangeInfo *kx,
              uint64_t epoch)
{
  kx->replay_max[epoch % MAX_EPOCHS] = 0;
  kx->replay_bitmap[epoch % MAX_EPOCHS] = 0;
}


/**
 * Forget every anti-replay window (all of #MAX_EPOCHS).
 *
 * @param kx key exchange to update
 */
static void
replay_reset_all (struct GSC_KeyExchangeInfo *kx)
{
  memset (kx->replay_max, 0, sizeof kx->replay_max);
  memset (kx->replay_bitmap, 0, sizeof kx->replay_bitmap);
}


/**
 * Would a record with sequence number @a sqn in @a epoch be a replay?
 *
 * RFC 9147, Section 4.5.1.  Note this only *checks*: the window must not
 * be updated until the record has been deprotected successfully, which is
 * what #replay_commit() is for.
 *
 * @param kx key exchange the record arrived on
 * @param epoch epoch the record claims
 * @param sqn sequence number the record claims
 * @return #GNUNET_OK if the record is new, #GNUNET_SYSERR if it is a
 *         replay or falls off the left edge of the window
 */
static enum GNUNET_GenericReturnValue
replay_check (const struct GSC_KeyExchangeInfo *kx,
              uint64_t epoch,
              uint64_t sqn)
{
  unsigned int idx = epoch % MAX_EPOCHS;
  uint64_t max = kx->replay_max[idx];
  uint64_t behind;

  if (sqn > max)
    return GNUNET_OK;     /* to the right of the window */
  behind = max - sqn;
  if (behind >= REPLAY_WINDOW_SIZE)
    return GNUNET_SYSERR;     /* too old to tell, so assume replay */
  if (0 != (kx->replay_bitmap[idx] & (1ULL << behind)))
    return GNUNET_SYSERR;     /* seen before */
  return GNUNET_OK;
}


/**
 * Record that a record with sequence number @a sqn in @a epoch has been
 * deprotected successfully, sliding the window right if needed.
 *
 * @param kx key exchange the record arrived on
 * @param epoch epoch of the record
 * @param sqn sequence number of the record
 */
static void
replay_commit (struct GSC_KeyExchangeInfo *kx,
               uint64_t epoch,
               uint64_t sqn)
{
  unsigned int idx = epoch % MAX_EPOCHS;
  uint64_t max = kx->replay_max[idx];
  uint64_t shift;

  if (sqn > max)
  {
    shift = sqn - max;
    kx->replay_bitmap[idx] = (shift >= REPLAY_WINDOW_SIZE)
                             ? 0
                             : (kx->replay_bitmap[idx] << shift);
    kx->replay_bitmap[idx] |= 1ULL;
    kx->replay_max[idx] = sqn;
    return;
  }
  kx->replay_bitmap[idx] |= (1ULL << (max - sqn));
}


static void
snapshot_transcript (const struct GNUNET_HashContext *ts_hash,
                     struct GNUNET_HashCode *snapshot)
{
  struct GNUNET_HashContext *tmp;

  tmp = GNUNET_CRYPTO_hash_context_copy (ts_hash);
  GNUNET_CRYPTO_hash_context_finish (tmp, snapshot);
}


/**
 * Inform all monitors about the KX state of the given peer.
 *
 * @param kx key exchange state to inform about
 */
static void
monitor_notify_all (struct GSC_KeyExchangeInfo *kx)
{
  struct MonitorNotifyMessage msg;

  msg.header.type = htons (GNUNET_MESSAGE_TYPE_CORE_MONITOR_NOTIFY);
  msg.header.size = htons (sizeof(msg));
  msg.state = htonl ((uint32_t) kx->status);
  msg.peer = kx->peer;
  msg.timeout = GNUNET_TIME_absolute_hton (kx->timeout);
  GNUNET_notification_context_broadcast (nc, &msg.header, GNUNET_NO);
  kx->last_notify_timeout = kx->timeout;
}


static void
restart_kx (struct GSC_KeyExchangeInfo *kx);

/**
 * Task triggered when a neighbour entry is about to time out
 * (and we should prevent this by sending an Ack in response
 * to a heartbeat).
 *
 * @param cls the `struct GSC_KeyExchangeInfo`
 */
static void
send_heartbeat (void *cls)
{
  struct GSC_KeyExchangeInfo *kx = cls;
  struct GNUNET_TIME_Relative retry;
  struct GNUNET_TIME_Relative left;
  struct Heartbeat hb;

  kx->heartbeat_task = NULL;
  left = GNUNET_TIME_absolute_get_remaining (kx->timeout);
  /* A heartbeat is a probe, not a formality: #handle_heartbeat() answers
     every one of them with an Ack, and that Ack is a record whose
     deprotection runs #update_timeout() and clears the counter below.  So
     #MAX_UNANSWERED_HEARTBEATS of them in a row without a single record
     coming back means the association is gone, whatever @e timeout still
     says.  Waiting for @e timeout regardless is what made a lost session
     cost #GNUNET_CONSTANTS_IDLE_CONNECTION_TIMEOUT (5 min) to notice -- and
     up to twice that to repair, because the peer that gives up first tears
     its session down silently and the other one then has to run its own
     full idle timeout before #restart_kx() gets a chance to re-run the
     exchange over the virtual link that was there the whole time. */
  if ((0 == left.rel_value_us) ||
      (kx->heartbeats_unanswered >= MAX_UNANSWERED_HEARTBEATS))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_INFO,
                "Session with `%s' timed out (%u heartbeats unanswered)\n",
                GNUNET_i2s (&kx->peer),
                kx->heartbeats_unanswered);
    GNUNET_STATISTICS_update (GSC_stats,
                              gettext_noop ("# sessions terminated by timeout"),
                              1,
                              GNUNET_NO);
    GSC_SESSIONS_end (&kx->peer);
    kx->status = GNUNET_CORE_KX_STATE_DOWN;
    monitor_notify_all (kx);
    restart_kx (kx);
    return;
  }
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Sending HEARTBEAT to `%s'\n",
              GNUNET_i2s (&kx->peer));
  GNUNET_STATISTICS_update (GSC_stats,
                            gettext_noop ("# heartbeat messages sent"),
                            1,
                            GNUNET_NO);
  hb.header.type =  htons (GNUNET_MESSAGE_TYPE_CORE_HEARTBEAT);
  hb.header.size = htons (sizeof hb);
  // FIXME when do we request update?
  hb.flags = 0;
  kx->heartbeats_unanswered++;
  GSC_KX_encrypt_and_transmit (kx, &hb, sizeof hb);
  if (GNUNET_YES != kx->association_up)
    return;     /* #check_rekey() tore it down and restarted the exchange */
  /* Do not let @e timeout stretch the probe interval: the point of the
     counter above is that the answer, not the clock, decides. */
  retry = GNUNET_TIME_relative_max (GNUNET_TIME_relative_min (
                                      HEARTBEAT_PROBE_FREQUENCY,
                                      left),
                                    MIN_HEARTBEAT_FREQUENCY);
  kx->heartbeat_task =
    GNUNET_SCHEDULER_add_delayed (retry, &send_heartbeat, kx);
}


/**
 * We've seen a valid message from the other peer.
 * Update the time when the session would time out
 * and delay sending our keep alive message further.
 *
 * @param kx key exchange where we saw activity
 */
static void
update_timeout (struct GSC_KeyExchangeInfo *kx)
{
  struct GNUNET_TIME_Relative delta;

  kx->timeout =
    GNUNET_TIME_relative_to_absolute (GNUNET_CONSTANTS_IDLE_CONNECTION_TIMEOUT);
  delta =
    GNUNET_TIME_absolute_get_difference (kx->last_notify_timeout, kx->timeout);
  if (delta.rel_value_us > 5LL * 1000LL * 1000LL)
  {
    /* we only notify monitors about timeout changes if those
       are bigger than the threshold (5s) */
    monitor_notify_all (kx);
  }
  /* The peer answered, so nothing is outstanding any more. */
  kx->heartbeats_unanswered = 0;
  if (NULL != kx->heartbeat_task)
    GNUNET_SCHEDULER_cancel (kx->heartbeat_task);
  /* Probe again #HEARTBEAT_PROBE_FREQUENCY after the last thing we heard,
     not halfway to @e timeout: an idle association that is fine costs one
     heartbeat and one Ack per interval, while one that is not is noticed
     within #MAX_UNANSWERED_HEARTBEATS intervals instead of after the full
     #GNUNET_CONSTANTS_IDLE_CONNECTION_TIMEOUT.  A link carrying traffic
     re-arms this on every record and so still never sends one. */
  kx->heartbeat_task = GNUNET_SCHEDULER_add_delayed (HEARTBEAT_PROBE_FREQUENCY,
                                                     &send_heartbeat,
                                                     kx);
}


/**
 * Send initiator hello
 *
 * @param kx key exchange context
 */
static void
send_initiator_hello (struct GSC_KeyExchangeInfo *kx);


/**
 * Deliver P2P message to interested clients.  Invokes send twice,
 * once for clients that want the full message, and once for clients
 * that only want the header
 *
 * @param cls the `struct GSC_KeyExchangeInfo`
 * @param m the message
 * @return #GNUNET_OK on success,
 *    #GNUNET_NO to stop further processing (no error)
 *    #GNUNET_SYSERR to stop further processing with error
 */
static int
deliver_message (void *cls, const struct GNUNET_MessageHeader *m)
{
  struct GSC_KeyExchangeInfo *kx = cls;

  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Decrypted message of type %d from %s\n",
              ntohs (m->type),
              GNUNET_i2s (&kx->peer));
  GSC_CLIENTS_deliver_message (&kx->peer,
                               m,
                               ntohs (m->size),
                               GNUNET_CORE_OPTION_SEND_FULL_INBOUND);
  GSC_CLIENTS_deliver_message (&kx->peer,
                               m,
                               sizeof(struct GNUNET_MessageHeader),
                               GNUNET_CORE_OPTION_SEND_HDR_INBOUND);
  return GNUNET_OK;
}


/**
 * Arm @e resend_task for the next retransmission of the flight in
 * @e resend_env and back the timer off for the one after that.
 *
 * RFC 9147, Section 5.8: "implementations SHOULD use an initial timer
 * value of 1000 ms and double the value at each retransmission, up to no
 * less than 60 seconds."
 *
 * @param kx key exchange whose flight to schedule
 * @param cb task to run when the timer fires
 */
static void
schedule_resend (struct GSC_KeyExchangeInfo *kx,
                 GNUNET_SCHEDULER_TaskCallback cb)
{
  GNUNET_assert (NULL == kx->resend_task);
  kx->resend_task = GNUNET_SCHEDULER_add_delayed (kx->resend_delay, cb, kx);
  kx->resend_delay =
    GNUNET_TIME_relative_min (RESEND_TIMEOUT_MAX,
                              GNUNET_TIME_relative_multiply (kx->resend_delay,
                                                             2));
}


/**
 * Start a handshake flight: @a kx will retransmit it #RESEND_MAX_TRIES
 * times, starting after #RESEND_TIMEOUT and backing off from there.
 *
 * @param kx key exchange whose flight to start
 * @param cb task to run when the timer fires
 */
static void
start_resend (struct GSC_KeyExchangeInfo *kx,
              GNUNET_SCHEDULER_TaskCallback cb)
{
  kx->resend_tries_left = RESEND_MAX_TRIES;
  kx->resend_delay = RESEND_TIMEOUT;
  schedule_resend (kx, cb);
}


/**
 * Discard the state of the handshake @a kx is in the middle of, so that a
 * new one can be started.  Deliberately leaves the *session* -- traffic
 * keys, @e heartbeat_task, @e timeout, what clients were told -- alone:
 * those stay valid until a new handshake actually completes.
 *
 * @param kx key exchange whose handshake state to drop
 */
static void
reset_handshake (struct GSC_KeyExchangeInfo *kx)
{
  /* Any handshake message we were still resending belongs to the exchange
     we are abandoning here.  #send_initiator_hello() /
     #send_responder_hello() overwrite @e resend_env and @e resend_task
     without clearing them first, so without this the old envelope leaks
     and -- worse -- the old task keeps running with its handle lost: a
     second resend chain that no GNUNET_SCHEDULER_cancel() can reach, still
     firing on @a kx after #handle_transport_notify_disconnect() has freed
     it. */
  if (NULL != kx->resend_task)
  {
    GNUNET_SCHEDULER_cancel (kx->resend_task);
    kx->resend_task = NULL;
  }
  if (NULL != kx->resend_env)
  {
    GNUNET_MQ_discard (kx->resend_env);
    kx->resend_env = NULL;
  }
  if (NULL != kx->transcript_hash_ctx)
  {
    GNUNET_CRYPTO_hash_context_abort (kx->transcript_hash_ctx);
    kx->transcript_hash_ctx = NULL;
  }
  /* There is no flight to recognise a retransmission of any more. */
  memset (&kx->ih_hash, 0, sizeof (kx->ih_hash));
  memset (&kx->rh_hash, 0, sizeof (kx->rh_hash));
  cleanup_handshake_secrets (kx);
}


/**
 * Give up on the exchange @a kx is in *and* on the session it may have
 * established, and return it to a state in which a fresh handshake can be
 * run.  Leaves @a kx in #GNUNET_CORE_KX_STATE_DOWN without notifying
 * monitors; every caller either moves on to a new state right away or
 * notifies itself.
 *
 * @param kx key exchange to reset
 */
static void
abandon_exchange (struct GSC_KeyExchangeInfo *kx)
{
  reset_handshake (kx);
  GSC_SESSIONS_end (&kx->peer);
  kx->association_up = GNUNET_NO;
  /* An armed heartbeat task belongs to the association we are dropping
     here.  Left behind it keeps encrypting heartbeats with key material
     that is no longer current, and #handle_initiator_done() would find it
     still set. */
  if (NULL != kx->heartbeat_task)
  {
    GNUNET_SCHEDULER_cancel (kx->heartbeat_task);
    kx->heartbeat_task = NULL;
  }
  kx->heartbeats_unanswered = 0;
  /* A new association starts over at epoch 0 and sequence number 0.
     Carrying @e their_max_epoch of a long-lived predecessor into it makes
     #handle_encrypted_message() reject the first records of the new one as
     "too old", and a stale anti-replay window would reject them as
     replays. */
  kx->their_max_epoch = 0;
  kx->current_epoch = 0;
  kx->current_sqn = 0;
  replay_reset_all (kx);
  kx->status = GNUNET_CORE_KX_STATE_DOWN;
}


static void
restart_kx (struct GSC_KeyExchangeInfo *kx)
{
  const struct GNUNET_HashCode *my_identity_hash;
  struct GNUNET_HashCode h1;

  // TODO what happens if we're in the middle of a peer id change?
  // TODO there's a small chance this gets already called when we don't have a
  // peer id yet. Add a kx, insert into the list, mark it as to be completed
  // and let the callback to pils finish the rest once we got the peer id

  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Initiating key exchange with peer %s\n",
              GNUNET_i2s (&kx->peer));
  GNUNET_STATISTICS_update (GSC_stats,
                            gettext_noop ("# key exchanges initiated"),
                            1,
                            GNUNET_NO);

  /* Whatever we still had -- an exchange in progress, an established
     session, an armed heartbeat -- does not survive this.  Drop it before
     telling monitors where we are, so that they do not see the state of the
     exchange we are leaving reported as if it were still current: that is
     why a restart from #GNUNET_CORE_KX_STATE_INITIATOR_HELLO_SENT used to
     show up as two consecutive "Hello sent (I)" notifications. */
  abandon_exchange (kx);
  monitor_notify_all (kx);
  my_identity_hash = GNUNET_PILS_get_identity_hash (GSC_pils);
  GNUNET_assert (NULL != my_identity_hash);
  GNUNET_CRYPTO_hash (&kx->peer, sizeof(struct GNUNET_PeerIdentity), &h1);
  if (0 < GNUNET_CRYPTO_hash_cmp (&h1, my_identity_hash))
  {
    /* peer with "lower" identity starts KX, otherwise we typically end up
       with both peers starting the exchange and transmit the 'set key'
       message twice */
    GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                "I am the initiator, sending hello\n");
    kx->role = ROLE_INITIATOR;
    send_initiator_hello (kx);
  }
  else
  {
    /* peer with "higher" identity starts a delayed KX, if the "lower" peer
     * does not start a KX since it sees no reasons to do so  */
    GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                "I am the responder, yielding and await initiator hello\n");
    kx->status = GNUNET_CORE_KX_STATE_AWAIT_INITIATION;
    kx->role = ROLE_RESPONDER;
    monitor_notify_all (kx);
  }
}


/**
 * Function called by transport to notify us that
 * a peer connected to us (on the network level).
 * Starts the key exchange with the given peer.
 *
 * @param cls closure (NULL)
 * @param mq message queue towards peer
 * @param peer_id (optional, may be NULL) the peer id of the connecting peer
 * @return key exchange information context
 */
static void *
handle_transport_notify_connect (void *cls,
                                 const struct GNUNET_PeerIdentity *peer_id,
                                 struct GNUNET_MQ_Handle *mq)
{
  const struct GNUNET_PeerIdentity *my_identity;
  struct GSC_KeyExchangeInfo *kx;
  (void) cls;
  my_identity = GNUNET_PILS_get_identity (GSC_pils);
  GNUNET_assert (NULL != my_identity);
  if (0 == memcmp (peer_id, my_identity, sizeof *peer_id))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                "Ignoring connection to self\n");
    return NULL;
  }
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Incoming connection of peer with %s\n",
              GNUNET_i2s (peer_id));

  /* Set up kx struct */
  kx = GNUNET_new (struct GSC_KeyExchangeInfo);
  kx->mst = GNUNET_MST_create (&deliver_message, kx);
  kx->mq = mq;
  GNUNET_memcpy (&kx->peer, peer_id, sizeof (struct GNUNET_PeerIdentity));
  GNUNET_CONTAINER_DLL_insert (kx_head, kx_tail, kx);

  restart_kx (kx);
  return kx;
}


/**
 * TODO
 * propose a new scheme: don't choose an initiator and responder based on
 * hashing the peer ids, but:
 * let each peer be their own initiator (and responder) when opening a channel
 * towards another peer. It should be fine to have two channels in 'both
 * directions' (one as responder, one as initiator) under the hood. This can be
 * opaque to the upper layers.
 * FIXME: (MSC) This is probably a bad idea in terms of security of the AKE!
 */

/**
 * Schedule for
 *  - forwarding the transcript hash context and
 *  - deriving/generating keys/finished fields
 *
 * Forwarding:                   Deriving               Messages
 * -> pk_e
 * -> r_I
 * -> H(pk_R)
 *                               -> ES, HS, *HTS
 *                               -> sig_R
 * ---------------------------------------------------- send InitiatorHello
 * -> pk_e_R
 * -> r_R
 *                               -> sig_R
 *                               -> *HTS
 * -> {pc_R, svcinfo_R}RHTS
 *                               -> finished_R
 * -> {finished_R}RHTS
 *                               -> MS, RATS_0
 * ---------------------------------------------------- send ResponderHello
 * -> sig_I
 *                               -> finished_I
 * -> {finished_I}IHTS
 *                               -> IATS_0
 * ---------------------------------------------------- send InitiatorDone
 */

// TODO find a way to assert that a key is not yet existing before generating
// TODO find a way to assert that a key is not already existing before using
/**
 * ES = HKDF-Extract(0, 0).
 *
 * There is no PSK and no 0-RTT in CAKE, so the Early Secret is extracted
 * from zero IKM (a string of Hash.length zero bytes), as in TLS 1.3
 * (RFC 8446 §7.1).  ES is only used to derive HS; it is not a traffic
 * secret and is not stored in the key exchange.
 *
 * @param[out] es the Early Secret (ES)
 */
static void
derive_es (struct GNUNET_ShortHashCode *es)
{
  struct GNUNET_ShortHashCode zero;

  memset (&zero, 0, sizeof zero);
  if (GNUNET_OK !=
      GNUNET_CRYPTO_hkdf_extract (es,
                                  &zero, sizeof zero,   /* salt = 0 */
                                  &zero, sizeof zero))  /* ikm  = 0 */
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Something went wrong extracting ES\n");
    GNUNET_assert (0);
  }
}


/*
 * Derive the per-epoch sequence number encryption key.
 * sn_key = HKDF-Expand-Label(TS, "sn", "", 32), used to encrypt the
 * sequence number of records protected with the traffic secret TS.
 */
static void
derive_sn (const struct GNUNET_ShortHashCode *secret,
           unsigned char*sn,
           size_t sn_len)
{
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_hkdf_expand (
                   sn,
                   sn_len,
                   secret,
                   GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
                   GNUNET_CRYPTO_kdf_arg_string ("sn")));
}


/**
 * HS = HKDF-Extract(Derive-Secret(ES, "derived", ""), DHE)
 *
 * The Handshake Secret is extracted from the single ephemeral X25519 shared
 * secret DHE, as in TLS 1.3 (RFC 8446 §7.1).  There is no second KEM.
 *
 * @param es the Early Secret
 * @param dhe the ephemeral X25519 shared secret (DHE), as produced by
 *            #GNUNET_CRYPTO_ecc_ecdh
 * @param[out] handshake_secret the Handshake Secret (HS)
 */
static void
derive_hs (const struct GNUNET_ShortHashCode *es,
           const struct GNUNET_HashCode *dhe,
           struct GNUNET_ShortHashCode *handshake_secret)
{
  struct GNUNET_ShortHashCode derived_early_secret;

  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "Deriving HS\n");
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "ES: %s\n", GNUNET_B2S (es));
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "DHE: %s\n", GNUNET_B2S (dhe));
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_hkdf_expand (
                   &derived_early_secret,
                   sizeof (derived_early_secret),
                   es,
                   GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
                   GNUNET_CRYPTO_kdf_arg_string (DERIVED_STR)));
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "dES: %s\n",
              GNUNET_B2S (&derived_early_secret));
  if (GNUNET_OK !=
      GNUNET_CRYPTO_hkdf_extract (handshake_secret,
                                  &derived_early_secret,
                                  sizeof (derived_early_secret),
                                  dhe, sizeof (*dhe)))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Something went wrong extracting HS\n");
    GNUNET_assert (0);
  }
}


/**
 * Derive the initiator handshake secret
 * @param kx key exchange info
 */
static void
derive_ihts (const struct GNUNET_HashCode *transcript,
             const struct GNUNET_ShortHashCode *hs,
             struct GNUNET_ShortHashCode *ihts)
{
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_hkdf_expand (
                   ihts,                                           // result
                   sizeof (*ihts),                          // result len
                   hs,                          // prk?
                   GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
                   GNUNET_CRYPTO_kdf_arg_string (I_HS_TRAFFIC_STR),
                   GNUNET_CRYPTO_kdf_arg_auto  (transcript)));
}


/**
 * Derive the responder handshake secret
 * @param kx key exchange info
 */
static void
derive_rhts (const struct GNUNET_HashCode *transcript,
             const struct GNUNET_ShortHashCode *hs,
             struct GNUNET_ShortHashCode *rhts)
{
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_hkdf_expand (
                   rhts,
                   sizeof (*rhts),
                   hs,                          // prk? TODO
                   GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
                   GNUNET_CRYPTO_kdf_arg_string (R_HS_TRAFFIC_STR),
                   GNUNET_CRYPTO_kdf_arg_auto (transcript)));
}


/**
 * MS = HKDF-Extract(Derive-Secret(HS, "derived", ""), 0)
 *
 * There is no second KEM in the signed ephemeral key exchange, so the IKM to
 * the Master Secret is zero (a string of Hash.length zero bytes), as in TLS
 * 1.3 (RFC 8446 §7.1).
 *
 * @param hs the Handshake Secret
 * @param[out] ms the Master Secret (MS)
 */
static void
derive_ms (const struct GNUNET_ShortHashCode *hs,
           struct GNUNET_ShortHashCode *ms)
{
  struct GNUNET_ShortHashCode derived_handshake_secret;
  struct GNUNET_ShortHashCode zero;

  memset (&zero, 0, sizeof zero);
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_hkdf_expand (
                   &derived_handshake_secret,
                   sizeof (derived_handshake_secret),
                   hs,
                   GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
                   GNUNET_CRYPTO_kdf_arg_string (DERIVED_STR)));
  if (GNUNET_OK !=
      GNUNET_CRYPTO_hkdf_extract (ms,
                                  &derived_handshake_secret,
                                  sizeof (derived_handshake_secret),
                                  &zero, sizeof zero))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Something went wrong extracting MS\n");
    GNUNET_assert (0);
  }
}


/**
 * Generate per record nonce as per
 * https://www.rfc-editor.org/rfc/rfc8446#section-5.3
 * using per key nonce and sequence number
 */
static void
generate_per_record_nonce (
  uint64_t seq,
  const uint8_t write_iv[AEAD_NONCE_BYTES],
  uint8_t per_record_write_iv[AEAD_NONCE_BYTES])
{
  uint64_t seq_nbo;
  uint64_t *write_iv_ptr;
  unsigned int byte_offset;

  seq_nbo = GNUNET_htonll (seq);
  memcpy (per_record_write_iv,
          write_iv,
          AEAD_NONCE_BYTES);
  byte_offset =
    AEAD_NONCE_BYTES - sizeof (uint64_t);
  write_iv_ptr = (uint64_t*) (per_record_write_iv + byte_offset);
  *write_iv_ptr ^= seq_nbo;
}


/**
 * key = HKDF-Expand [I,R][A,H]TS, "key", 32)
 * nonce = HKDF-Expand ([I,R][A,H]TS, "iv", 24)
 */
static void
derive_per_message_secrets (
  const struct GNUNET_ShortHashCode *ts,
  uint64_t seq,
  unsigned char key[AEAD_KEY_BYTES],
  unsigned char nonce[AEAD_NONCE_BYTES])
{
  unsigned char nonce_tmp[AEAD_NONCE_BYTES];
  /* derive actual key */
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_hkdf_expand (
                   key,
                   AEAD_KEY_BYTES,
                   ts,
                   GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
                   GNUNET_CRYPTO_kdf_arg_string (KEY_STR)));

  /* derive nonce */
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_hkdf_expand (
                   nonce_tmp,
                   AEAD_NONCE_BYTES,
                   ts,
                   GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
                   GNUNET_CRYPTO_kdf_arg_string (IV_STR)));
  generate_per_record_nonce (seq,
                             nonce_tmp,
                             nonce);
}


/**
 * Derive the next application secret
 * @param kx key exchange info
 */
static void
derive_next_ats (const struct GNUNET_ShortHashCode *old_ats,
                 struct GNUNET_ShortHashCode *new_ats)
{
  int8_t ret;

  // FIXME: Not sure of PRK and output may overlap here!
  ret = GNUNET_CRYPTO_hkdf_expand (
    new_ats,
    sizeof (*new_ats),
    old_ats,
    GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
    GNUNET_CRYPTO_kdf_arg_string (TRAFFIC_UPD_STR));
  if (GNUNET_OK != ret)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Something went wrong deriving next *ATS key\n");
    GNUNET_assert (0);
  }
}


/**
 * Derive the initiator application secret
 * @param kx key exchange info
 */
static void
derive_initial_ats (const struct GNUNET_HashCode *transcript,
                    const struct GNUNET_ShortHashCode *ms,
                    enum GSC_KX_Role role,
                    struct GNUNET_ShortHashCode *initial_ats)
{
  const char *traffic_str;

  if (ROLE_INITIATOR == role)
    traffic_str = I_AP_TRAFFIC_STR;
  else
    traffic_str = R_AP_TRAFFIC_STR;
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_hkdf_expand (
                   initial_ats,                                           // result
                   sizeof (*initial_ats),                          // result len
                   ms,
                   GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
                   GNUNET_CRYPTO_kdf_arg_string (traffic_str),
                   GNUNET_CRYPTO_kdf_arg_auto (transcript)));
}


/**
 * finished_R = HMAC(fk_R, Transcript-Hash(svcinfo_R))
 *
 * As in TLS 1.3 (RFC 8446 §4.4.4), the finished key is derived from the
 * responder handshake traffic secret (RHTS), not from MS: sig_R authenticates
 * the responder, and finished_R provides key confirmation over the transcript
 * up to svcinfo_R.
 *
 * @param transcript Transcript-Hash(svcinfo_R)
 * @param rhts the responder handshake traffic secret
 * @param[out] result the responder finished field
 */
static void
generate_responder_finished (const struct GNUNET_HashCode *transcript,
                             const struct GNUNET_ShortHashCode *rhts,
                             struct GNUNET_HashCode *result)
{
  struct GNUNET_CRYPTO_AuthKey fk_R;

  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_hkdf_expand (
                   &fk_R,
                   sizeof (fk_R),
                   rhts,
                   GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
                   GNUNET_CRYPTO_kdf_arg_string (R_FINISHED_STR)));
  GNUNET_CRYPTO_hmac (&fk_R,
                      transcript,
                      sizeof (*transcript),
                      result);
}


/**
 * finished_I = HMAC(fk_I, Transcript-Hash(sig_I))
 *
 * As in TLS 1.3 (RFC 8446 §4.4.4), the finished key is derived from the
 * initiator handshake traffic secret (IHTS), not from MS: sig_I authenticates
 * the initiator, and finished_I provides key confirmation over the transcript
 * up to sig_I.
 *
 * @param transcript Transcript-Hash(sig_I)
 * @param ihts the initiator handshake traffic secret
 * @param[out] result the initiator finished field
 */
static void
generate_initiator_finished (const struct GNUNET_HashCode *transcript,
                             const struct GNUNET_ShortHashCode *ihts,
                             struct GNUNET_HashCode *result)
{
  struct GNUNET_CRYPTO_AuthKey fk_I;

  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_hkdf_expand (
                   &fk_I,
                   sizeof (fk_I),
                   ihts,
                   GNUNET_CRYPTO_kdf_arg_string (CAKE_LABEL),
                   GNUNET_CRYPTO_kdf_arg_string (I_FINISHED_STR)));
  GNUNET_CRYPTO_hmac (&fk_I,
                      transcript,
                      sizeof (*transcript),
                      result);
}


/**
 * Sign the transcript hash with the peer's long-term Ed25519 identity key.
 *
 * The signed content is 64 zero bytes || context_str || 0x00 || hash,
 * the analogue of the CertificateVerify of TLS 1.3 (RFC 8446 §4.4.3).
 * The context strings (#SIG_R_CONTEXT_STR, #SIG_I_CONTEXT_STR) differ so
 * that a signature over one transcript point cannot be reused for the
 * other, and so that CAKE signatures are disjoint from any other use of
 * the identity key.
 *
 * @param priv our long-term Ed25519 private key
 * @param context_str the context string (#SIG_R_CONTEXT_STR or #SIG_I_CONTEXT_STR)
 * @param transcript_hash Transcript-Hash at the appropriate point
 * @param[out] sig the resulting Ed25519 signature
 */
static void
sign_ephemeral (const struct GNUNET_CRYPTO_EddsaPrivateKey *priv,
                const char *context_str,
                const struct GNUNET_HashCode *transcript_hash,
                struct GNUNET_CRYPTO_EddsaSignature *sig)
{
  size_t ctx_len = strlen (context_str);
  size_t msg_len = 64 + ctx_len + 1 + sizeof (*transcript_hash);
  unsigned char buf[msg_len];
  unsigned char *p = buf;

  memset (p, 0, 64);
  p += 64;
  GNUNET_memcpy (p, context_str, ctx_len);
  p += ctx_len;
  *p = 0x00;
  p += 1;
  GNUNET_memcpy (p, transcript_hash, sizeof (*transcript_hash));
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CRYPTO_eddsa_sign_raw (priv,
                                               buf,
                                               msg_len,
                                               sig));
}


/**
 * Verify an ephemeral-key signature against a peer's long-term Ed25519
 * identity key.  Counterpart of #sign_ephemeral.
 *
 * @param transcript_hash Transcript-Hash at the appropriate point
 * @param context_str the context string matching what was signed
 * @param sig the signature to verify
 * @param pub the peer's long-term Ed25519 public key
 * @return #GNUNET_OK if the signature is valid
 */
static enum GNUNET_GenericReturnValue
verify_ephemeral (const struct GNUNET_HashCode *transcript_hash,
                  const char *context_str,
                  const struct GNUNET_CRYPTO_EddsaSignature *sig,
                  const struct GNUNET_CRYPTO_EddsaPublicKey *pub)
{
  size_t ctx_len = strlen (context_str);
  size_t msg_len = 64 + ctx_len + 1 + sizeof (*transcript_hash);
  unsigned char buf[msg_len];
  unsigned char *p = buf;

  memset (p, 0, 64);
  p += 64;
  GNUNET_memcpy (p, context_str, ctx_len);
  p += ctx_len;
  *p = 0x00;
  p += 1;
  GNUNET_memcpy (p, transcript_hash, sizeof (*transcript_hash));
  return GNUNET_CRYPTO_eddsa_verify_raw (buf,
                                         msg_len,
                                         sig,
                                         pub);
}


static void
resend_responder_hello (void *cls)
{
  struct GSC_KeyExchangeInfo *kx = cls;

  kx->resend_task = NULL;
  if (0 == kx->resend_tries_left)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "Restarting KX\n");
    restart_kx (kx);
    return;
  }
  kx->resend_tries_left--;
  GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
              "Resending responder hello. Retries left: %u\n",
              kx->resend_tries_left);
  GNUNET_MQ_send_copy (kx->mq, kx->resend_env);
  schedule_resend (kx, &resend_responder_hello);
}


void
send_responder_hello (struct GSC_KeyExchangeInfo *kx,
                      const struct GNUNET_HashCode *dhe)
{
  const struct GNUNET_CRYPTO_EddsaPrivateKey *my_private_key;
  struct ResponderHello *rhm;
  struct GNUNET_MQ_Envelope *env;
  struct GNUNET_HashContext *hc;
  struct GNUNET_ShortHashCode es;
  struct GNUNET_ShortHashCode hs;
  struct GNUNET_ShortHashCode rhts;
  struct GNUNET_ShortHashCode ihts;
  struct GNUNET_ShortHashCode ms;
  struct GNUNET_HashCode transcript;
  unsigned char enc_key[AEAD_KEY_BYTES];
  unsigned char enc_nonce[AEAD_NONCE_BYTES];

  /* Plaintext payload (pc_R, svcinfo_R), later encrypted with RHTS seq 0 */
  struct ResponderHelloPayload *rhp;
  size_t rhp_len = sizeof (*rhp) + strlen (my_services_info);
  unsigned char rhp_buf[rhp_len];
  size_t ct_len = rhp_len                       /* {pc_R, svcinfo_R}RHTS */
                  + sizeof (struct GNUNET_HashCode)  /* finished_R */
                  + AEAD_TAG_BYTES * 2;             /* two tags */

  my_private_key = GNUNET_PILS_get_private_key (GSC_pils);
  if (NULL == my_private_key)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "No private key for our peer identity, cannot sign sig_R\n");
    GNUNET_CRYPTO_hash_context_abort (kx->transcript_hash_ctx);
    kx->transcript_hash_ctx = NULL;
    kx->status = GNUNET_CORE_KX_STATE_AWAIT_INITIATION;
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }

  env = GNUNET_MQ_msg_extra (rhm,
                             ct_len,
                             GNUNET_MESSAGE_TYPE_CORE_RESPONDER_HELLO);
  rhm->r_R = GNUNET_CRYPTO_random_u64 (UINT64_MAX);
  GNUNET_memcpy (&rhm->pk_e, &kx->pk_e, sizeof (kx->pk_e));

  hc = GNUNET_CRYPTO_hash_context_copy (kx->transcript_hash_ctx);

  /* Feed the ResponderHello header through pk_e into the transcript.
   * T(pk_e_R) is the InitiatorHello followed by the ResponderHello up to and
   * including the responder's ephemeral key. */
  GNUNET_CRYPTO_hash_context_read (hc,
                                   rhm,
                                   offsetof (struct ResponderHello, sig_R));
  snapshot_transcript (hc, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(pk_e_R): `%s'\n",
              GNUNET_h2s (&transcript));
#endif

  /* Derive ES, HS, *HTS */
  derive_es (&es);
  derive_hs (&es, dhe, &hs);
  derive_rhts (&transcript, &hs, &rhts);
  derive_ihts (&transcript, &hs, &ihts);

  /* sig_R = Sign(sk_R, context_R || Transcript-Hash(T(pk_e_R))) */
  sign_ephemeral (my_private_key,
                  SIG_R_CONTEXT_STR,
                  &transcript,
                  &rhm->sig_R);

  /* Feed sig_R into the transcript → T(sig_R) */
  GNUNET_CRYPTO_hash_context_read (hc,
                                   &rhm->sig_R,
                                   sizeof (rhm->sig_R));

  /* Build plaintext payload: pc_R, svcinfo_R */
  rhp = (struct ResponderHelloPayload *) rhp_buf;
  rhp->peer_class = htons (GNUNET_CORE_CLASS_UNKNOWN);   /* TODO */
  GNUNET_memcpy (&rhp[1],
                 my_services_info,
                 strlen (my_services_info));

  /* Encrypt {pc_R, svcinfo_R} with RHTS seq 0 */
  derive_per_message_secrets (&rhts, 0, enc_key, enc_nonce);
  {
    unsigned long long out_ct_len;
    GNUNET_assert (0 == crypto_aead_xchacha20poly1305_ietf_encrypt (
                     (unsigned char *) &rhm[1], &out_ct_len,
                     rhp_buf, rhp_len,
                     NULL, 0, NULL, enc_nonce, enc_key));
    GNUNET_assert (out_ct_len == rhp_len + AEAD_TAG_BYTES);
  }

  /* Feed pc_R + svcinfo_R (plaintext) into transcript → T(svcinfo_R) */
  GNUNET_CRYPTO_hash_context_read (hc, rhp_buf, rhp_len);
  snapshot_transcript (hc, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(svcinfo_R): `%s'\n",
              GNUNET_h2s (&transcript));
#endif

  /* finished_R = HMAC(fk_R, T(svcinfo_R)), fk_R from RHTS */
  {
    struct GNUNET_HashCode finished;
    unsigned long long out_ct_len;
    unsigned char *finished_buf = (unsigned char *) &rhm[1]
                                  + rhp_len + AEAD_TAG_BYTES;
    generate_responder_finished (&transcript, &rhts, &finished);

    /* Encrypt {finished_R} with RHTS seq 1 */
    derive_per_message_secrets (&rhts, 1, enc_key, enc_nonce);
    GNUNET_assert (0 == crypto_aead_xchacha20poly1305_ietf_encrypt (
                     finished_buf, &out_ct_len,
                     (unsigned char *) &finished, sizeof (finished),
                     NULL, 0, NULL, enc_nonce, enc_key));
    GNUNET_assert (out_ct_len == sizeof (finished) + AEAD_TAG_BYTES);

    /* Feed finished_R (plaintext) into transcript → T(finished_R) */
    GNUNET_CRYPTO_hash_context_read (hc, &finished, sizeof (finished));
  }

  /* Derive MS and RATS_0 */
  derive_ms (&hs, &ms);
  snapshot_transcript (hc, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(finished_R): `%s'\n",
              GNUNET_h2s (&transcript));
#endif
  derive_initial_ats (&transcript, &ms, ROLE_RESPONDER, &kx->current_ats);

  /* Lock into struct */
  GNUNET_CRYPTO_hash_context_abort (kx->transcript_hash_ctx);
  kx->transcript_hash_ctx = hc;
  kx->handshake_secret = hs;
  kx->ihts = ihts;
  kx->rhts = rhts;
  kx->master_secret = ms;
  kx->current_epoch = 0;
  kx->current_sqn = 0;
  derive_per_message_secrets (&kx->current_ats,
                              kx->current_sqn,
                              enc_key,
                              enc_nonce);

  GNUNET_MQ_send_copy (kx->mq, env);
  kx->resend_env = env;
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "Sent ResponderHello: %d %d\n", kx->role,
              kx->status);
  start_resend (kx, &resend_responder_hello);
  kx->status = GNUNET_CORE_KX_STATE_RESPONDER_HELLO_SENT;
  monitor_notify_all (kx);
  GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
}


/**
 * Finish handling the InitiatorHello @a ihm now that we are ready to
 * answer it.  The InitiatorHello is plaintext: there is no KEM to
 * decapsulate and no encrypted payload to decrypt.  We generate our
 * ephemeral key, compute DHE, and call #send_responder_hello.
 *
 * @param kx key exchange the hello arrived on
 * @param ihm the InitiatorHello, still owned by the message handler
 */
static void
handle_initiator_hello_cont (struct GSC_KeyExchangeInfo *kx,
                             const struct InitiatorHello *ihm)
{
  const struct GNUNET_HashCode *my_identity_hash;
  struct GNUNET_HashCode h1;
  struct GNUNET_HashCode dhe;

  /* Feed the InitiatorHello (plaintext) into the transcript. */
  GNUNET_CRYPTO_hash_context_read (kx->transcript_hash_ctx,
                                   ihm,
                                   sizeof (*ihm));

  /* Generate our ephemeral key pair */
  GNUNET_CRYPTO_ecdhe_key_create (&kx->sk_e);
  GNUNET_CRYPTO_ecdhe_key_get_public (&kx->sk_e, &kx->pk_e);

  /* DHE <- ECDH(sk_e, pk_e_I) */
  if (GNUNET_OK !=
      GNUNET_CRYPTO_ecc_ecdh (&kx->sk_e, &ihm->pk_e, &dhe))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "ECDH failed for hello from `%s'\n",
                GNUNET_i2s (&kx->peer));
    GNUNET_CRYPTO_hash_context_abort (kx->transcript_hash_ctx);
    kx->transcript_hash_ctx = NULL;
    kx->status = GNUNET_CORE_KX_STATE_AWAIT_INITIATION;
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }

  /* Check that we are actually in the receiving role.  The initiator
   * identity is the peer the transport gave us this @a kx for; in the
   * signed-ECDH design it is not carried in the InitiatorHello but
   * authenticated later by sig_I in the InitiatorDone. */
  my_identity_hash = GNUNET_PILS_get_identity_hash (GSC_pils);
  GNUNET_assert (NULL != my_identity_hash);
  GNUNET_CRYPTO_hash (&kx->peer, sizeof (struct GNUNET_PeerIdentity), &h1);
  if (0 < GNUNET_CRYPTO_hash_cmp (&h1, my_identity_hash))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "Something went wrong - we have the lower value and should have"
                " sent the InitiatorHello, but instead received it.\n");
    GNUNET_CRYPTO_hash_context_abort (kx->transcript_hash_ctx);
    kx->transcript_hash_ctx = NULL;
    kx->status = GNUNET_CORE_KX_STATE_AWAIT_INITIATION;
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }

  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "Peer ID of other peer: %s\n",
              GNUNET_i2s (&kx->peer));
  monitor_notify_all (kx);
  send_responder_hello (kx, &dhe);
}


/**
 * Handle the InitiatorHello message
 *  - derives necessary keys from the plaintext parts
 *  - decrypts the encrypted part
 *  - replies with ResponderHello message
 * @param cls the key exchange info
 * @param ihm_e InitiatorHello message
 */
static void
handle_initiator_hello (void *cls, const struct InitiatorHello *ihm_e)
{
  const struct GNUNET_HashCode *my_identity_hash;
  struct GSC_KeyExchangeInfo *kx = cls;
  struct GNUNET_HashCode ih_hash;

  GNUNET_CRYPTO_hash (ihm_e,
                      ntohs (ihm_e->header.size),
                      &ih_hash);
  if (ROLE_INITIATOR == kx->role)
  {
    GNUNET_break_op (0);
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "I am an initiator! Tearing down...\n");
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  if (kx->status == GNUNET_CORE_KX_STATE_INITIATOR_HELLO_RECEIVED)
  {
    /* #handle_initiator_hello_cont() runs synchronously before we return,
       so nothing can observe this state from the outside.  Keep the guard
       anyway: reaching it means the state machine leaked a state, not that
       a peer did anything. */
    GNUNET_break (0);
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "Already received InitiatorHello: %d %d\n", kx->role, kx->status
                );
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  else if (kx->status > GNUNET_CORE_KX_STATE_INITIATOR_HELLO_RECEIVED)
  {
    if (0 == GNUNET_memcmp (&ih_hash,
                            &kx->ih_hash))
    {
      /* Not a new exchange at all: the initiator resent the very hello we
         are already answering, because our ResponderHello did not make it
         back in time (#resend_initiator_hello() sends a copy of the same
         envelope, so a retransmission is byte-identical).

         Starting over here is what breaks the pair.  A fresh
         #send_responder_hello() picks a new @e sk_e (and thus a new DHE)
         and feeds a new ResponderHello into the transcript, and the
         transcript is what both @e finished_R and @e finished_I are
         computed over.  The initiator answers whichever ResponderHello
         reaches it first and binds its InitiatorDone to *that*
         transcript, while we have moved on to the transcript of our latest
         one -- so #handle_initiator_done() cannot verify @e finished_I
         and drops it, every retransmission included.  Neither side can
         make progress and neither side sees an error: the initiator sits
         in #GNUNET_CORE_KX_STATE_INITIATOR_DONE_SENT reporting "Unexpected
         ResponderHello", we sit in #GNUNET_CORE_KX_STATE_RESPONDER_HELLO_SENT,
         and both merely run out of retries after RESEND_MAX_TRIES and start
         over -- with no reason for the next attempt to be any luckier.
         One InitiatorHello retransmission, which any hiccup on the path
         produces, is enough to lose the peer indefinitely.

         Retransmit our flight instead and leave the handshake state alone,
         per RFC 9147, Section 5.8: "implementations MUST retransmit their
         last flight in response to a retransmitted flight from the peer".
         Our own @e resend_task keeps its schedule; this only adds the
         answer the initiator is waiting for. */
      GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                  "InitiatorHello repeated by `%s' in state %d\n",
                  GNUNET_i2s (&kx->peer),
                  kx->status);
      GNUNET_STATISTICS_update (GSC_stats,
                                gettext_noop (
                                  "# InitiatorHello retransmissions received"),
                                1,
                                GNUNET_NO);
      if ((GNUNET_CORE_KX_STATE_RESPONDER_HELLO_SENT == kx->status) &&
          (NULL != kx->resend_env))
        GNUNET_MQ_send_copy (kx->mq,
                             kx->resend_env);
      /* Past that state the initiator already had our ResponderHello (we
         only leave it once @e finished_I verifies), so this is a duplicate
         that crossed with its InitiatorDone.  Nothing to answer, and
         nothing that may cost us the association we just built. */
      GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
      return;
    }
    /* The initiator has given up on whatever we still hold and started
       over.  Only the initiator drives this handshake, so follow it rather
       than dropping the hello.
       This used to return, which deadlocks the pair whenever we are in
       #GNUNET_CORE_KX_STATE_RESPONDER_CONNECTED: an InitiatorHello is not
       an EncryptedMessage and so does not refresh @e timeout, and nothing
       else ever leaves that state, so we would reject every retransmit
       until our own idle timeout fires -- five minutes during which the
       initiator restarts its exchange every 50s and we report the peer as
       connected.  In #GNUNET_CORE_KX_STATE_RESPONDER_HELLO_SENT it is a
       plain retransmit: the initiator resends precisely because it did not
       get our ResponderHello, and answering the hello it actually sent
       converges instead of leaving both sides to turn over on unrelated
       50s timers that need not ever re-phase.

       This is RFC 9147, Section 5.11: "In cases where a server believes it
       has an existing association [...] and it receives an epoch=0
       ClientHello, it SHOULD proceed with a new handshake but MUST NOT
       destroy the existing association until the client has demonstrated
       reachability [...] by completing a complete handshake including
       delivering a verifiable Finished message."

       So only the handshake state goes.  An InitiatorHello is not
       authenticated -- @e sig_I and @e finished_I in the InitiatorDone are
       what authenticate the initiator -- and must not be able to cost us an
       association on its own.  What we have keeps its traffic keys
       (@e association_up stays set, and the record layer keys off that
       rather than off @e status), its @e heartbeat_task and its @e timeout,
       and clients keep being told the peer is connected.
       #handle_initiator_done() does the swap once, and only once, @e sig_I
       and @e finished_I verify.  If it never does, the old association dies
       of its own idle timeout exactly as it would have. */
    GNUNET_log (GNUNET_ERROR_TYPE_INFO,
                "Peer `%s' restarted the key exchange in state %d, following\n",
                GNUNET_i2s (&kx->peer),
                kx->status);
    reset_handshake (kx);
  }
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "Received InitiatorHello: %d %d\n", kx->
              role, kx->status);
  GNUNET_assert (NULL == kx->transcript_hash_ctx);
  kx->transcript_hash_ctx = GNUNET_CRYPTO_hash_context_start ();
  GNUNET_assert (NULL != kx->transcript_hash_ctx);

  GNUNET_STATISTICS_update (GSC_stats,
                            gettext_noop ("# key exchanges initiated"),
                            1,
                            GNUNET_NO);

  kx->status = GNUNET_CORE_KX_STATE_INITIATOR_HELLO_RECEIVED;

  my_identity_hash = GNUNET_PILS_get_identity_hash (GSC_pils);
  GNUNET_assert (NULL != my_identity_hash);

  //      1. verify type _INITIATOR_HELLO
  //         - This is implicitly done by arriving within this handler
  //      2. verify H(pk_R) matches pk_R
  if (0 != memcmp (&ihm_e->h_pk_R,
                   my_identity_hash,
                   sizeof (struct GNUNET_HashCode)))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                "This message is not meant for us (H(PID) mismatch)\n");
    GNUNET_CRYPTO_hash_context_abort (kx->transcript_hash_ctx);
    kx->transcript_hash_ctx = NULL;
    /* Leaving @e status at #GNUNET_CORE_KX_STATE_INITIATOR_HELLO_RECEIVED
       here wedges the kx: every later hello then hits the "already
       received" guard above and is dropped, forever. */
    kx->status = GNUNET_CORE_KX_STATE_AWAIT_INITIATION;
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  /* From here on this is the hello we answer, so a byte-identical one is a
     retransmission of it and must not restart the exchange. */
  kx->ih_hash = ih_hash;
  /* The InitiatorHello is plaintext: no KEM to decapsulate, no encrypted
   * payload to decrypt.  The initiator is authenticated later by sig_I
   * in the InitiatorDone; its identity is the peer the transport gave us
   * this @a kx for. */
  handle_initiator_hello_cont (kx,
                               ihm_e);
}


static void
resend_initiator_done (void *cls)
{
  struct GSC_KeyExchangeInfo *kx = cls;

  kx->resend_task = NULL;
  if (0 == kx->resend_tries_left)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "Restarting KX\n");
    restart_kx (kx);
    return;
  }
  kx->resend_tries_left--;
  GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
              "Resending initiator done. Retries left: %u\n",
              kx->resend_tries_left);
  GNUNET_MQ_send_copy (kx->mq, kx->resend_env);
  schedule_resend (kx, &resend_initiator_done);
}


/**
 * Finish handling a ResponderHello: build and send the InitiatorDone.
 *
 * By the time this is called, #handle_responder_hello() has already
 * verified sig_R and finished_R, derived HS/RHTS/IHTS/MS, and locked the
 * transcript (at T(finished_R)) and the secrets into @a kx.  This function
 * signs sig_I, creates finished_I, derives IATS_0, and sends the flight.
 *
 * @param kx key exchange context with handshake secrets and transcript
 *            at T(finished_R)
 */
static void
handle_responder_hello_cont (struct GSC_KeyExchangeInfo *kx)
{
  const struct GNUNET_CRYPTO_EddsaPrivateKey *my_private_key;
  struct InitiatorDone *idm;
  struct GNUNET_MQ_Envelope *env;
  unsigned char enc_key[AEAD_KEY_BYTES];
  unsigned char enc_nonce[AEAD_NONCE_BYTES];
  struct GNUNET_HashCode transcript;

  /* sig_I = Sign(sk_I, context_I || Transcript-Hash(T(finished_R)))
   * The transcript is at T(finished_R) (left there by
   * #handle_responder_hello). */
  my_private_key = GNUNET_PILS_get_private_key (GSC_pils);
  if (NULL == my_private_key)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "No private key for our peer identity, cannot sign sig_I\n");
    GNUNET_CRYPTO_hash_context_abort (kx->transcript_hash_ctx);
    kx->transcript_hash_ctx = NULL;
    kx->status = GNUNET_CORE_KX_STATE_AWAIT_INITIATION;
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    restart_kx (kx);
    return;
  }

  snapshot_transcript (kx->transcript_hash_ctx, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(finished_R): `%s'\n",
              GNUNET_h2s (&transcript));
#endif

  /* Build InitiatorDone: header, reserved, sig_I, {finished_I}IHTS */
  env = GNUNET_MQ_msg (idm, GNUNET_MESSAGE_TYPE_CORE_INITIATOR_DONE);
  sign_ephemeral (my_private_key,
                  SIG_I_CONTEXT_STR,
                  &transcript,
                  &idm->sig_I);

  /* Feed header+reserved+sig_I into transcript → T(sig_I) */
  GNUNET_CRYPTO_hash_context_read (kx->transcript_hash_ctx,
                                   idm,
                                   offsetof (struct InitiatorDone, finished));
  snapshot_transcript (kx->transcript_hash_ctx, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(sig_I): `%s'\n",
              GNUNET_h2s (&transcript));
#endif

  /* finished_I = HMAC(fk_I, T(sig_I)), fk_I from IHTS */
  generate_initiator_finished (&transcript,
                               &kx->ihts,
                               &idm->finished);

  /* Encrypt {finished_I} with IHTS seq 0 */
  derive_per_message_secrets (&kx->ihts, 0, enc_key, enc_nonce);
  {
    struct GNUNET_HashCode finished_pt;
    unsigned long long out_ct_len;
    GNUNET_memcpy (&finished_pt, &idm->finished, sizeof (finished_pt));
    GNUNET_assert (0 == crypto_aead_xchacha20poly1305_ietf_encrypt (
                     (unsigned char *) &idm->finished, &out_ct_len,
                     (unsigned char *) &finished_pt, sizeof (finished_pt),
                     NULL, 0, NULL, enc_nonce, enc_key));
    GNUNET_assert (out_ct_len == sizeof (finished_pt) + AEAD_TAG_BYTES);

    /* Feed finished_I (plaintext) into transcript → T(finished_I) */
    GNUNET_CRYPTO_hash_context_read (kx->transcript_hash_ctx,
                                     &finished_pt,
                                     sizeof (finished_pt));
  }

  /* Derive IATS_0 from MS and T(finished_I) */
  snapshot_transcript (kx->transcript_hash_ctx, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(finished_I): `%s'\n",
              GNUNET_h2s (&transcript));
#endif
  derive_initial_ats (&transcript,
                      &kx->master_secret,
                      ROLE_INITIATOR,
                      &kx->current_ats);
  kx->current_epoch = 0;
  kx->current_sqn = 0;
  /* We start sending under this epoch here, so it has to be dated here too.
     #check_if_ack_or_heartbeat() only sets @e current_epoch_expiration once
     the responder's Ack arrives; until then it holds whatever the previous
     association left (zero for a first exchange), and #check_rekey() treats
     a past expiration as "rekey now".  Anything we send while waiting for
     the Ack -- the Ack we answer an early heartbeat with, say -- would then
     burn an epoch the responder has no reason to expect. */
  kx->current_epoch_expiration =
    GNUNET_TIME_relative_to_absolute (EPOCH_EXPIRATION);
  /* Application traffic keys are installed, so from the record layer's
     point of view the association exists from here: we have to be able to
     deprotect the responder's Ack, which arrives before the handshake is
     confirmed.  The client-visible session is created only once it does. */
  replay_reset_all (kx);
  kx->association_up = GNUNET_YES;
  derive_per_message_secrets (&kx->current_ats,
                              kx->current_sqn,
                              enc_key,
                              enc_nonce);

  GNUNET_MQ_send_copy (kx->mq, env);
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "Sent InitiatorDone: %d %d\n", kx->role,
              kx->status);

  kx->resend_env = env;
  start_resend (kx, &resend_initiator_done);
  kx->status = GNUNET_CORE_KX_STATE_INITIATOR_DONE_SENT;
  monitor_notify_all (kx);
  GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
}


static int
check_responder_hello (void *cls, const struct ResponderHello *m)
{
  uint16_t size = ntohs (m->header.size);

  /* Minimum: plaintext header (through sig_R) + {pc_R, svcinfo_R}RHTS
   * (at least peer_class + tag) + {finished_R}RHTS (Hash + tag). */
  if (size < sizeof (*m)
      + sizeof (struct ResponderHelloPayload)
      + AEAD_TAG_BYTES
      + sizeof (struct GNUNET_HashCode)
      + AEAD_TAG_BYTES)
  {
    return GNUNET_SYSERR;
  }
  return GNUNET_OK;
}


/**
 * Handle Responder Hello message
 * @param cls key exchange info
 * @param rhm_e ResponderHello message
 */
static void
handle_responder_hello (void *cls, const struct ResponderHello *rhm_e)
{
  struct GSC_KeyExchangeInfo *kx = cls;
  struct GNUNET_HashCode transcript;
  struct GNUNET_HashCode rh_hash;
  struct GNUNET_HashContext *hc;
  struct GNUNET_HashCode dhe;
  struct GNUNET_ShortHashCode es;
  struct GNUNET_ShortHashCode hs;
  struct GNUNET_ShortHashCode rhts;
  struct GNUNET_ShortHashCode ihts;
  struct GNUNET_ShortHashCode ms;
  unsigned char enc_key[AEAD_KEY_BYTES];
  unsigned char enc_nonce[AEAD_NONCE_BYTES];
  enum GNUNET_GenericReturnValue ret;

  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "Received ResponderHello: %d %d\n", kx->
              role, kx->status);

  GNUNET_CRYPTO_hash (rhm_e,
                      ntohs (rhm_e->header.size),
                      &rh_hash);
  if (ROLE_RESPONDER == kx->role)
  {
    GNUNET_break_op (0);
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "I am the responder! Ignoring.\n");
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  if (GNUNET_CORE_KX_STATE_INITIATOR_HELLO_SENT != kx->status)
  {
    if ((GNUNET_CORE_KX_STATE_INITIATOR_DONE_SENT == kx->status) &&
        (0 == GNUNET_memcmp (&rh_hash,
                             &kx->rh_hash)))
    {
      /* The responder resent the ResponderHello we already answered, which
         means our InitiatorDone did not reach it.  That is an ordinary
         retransmission, not a protocol violation -- the GNUNET_break_op()
         below used to report it as one, which is what "Unexpected
         ResponderHello in state 6" in the logs is.  Answer it the way
         RFC 9147, Section 5.8 requires: "implementations MUST retransmit
         their last flight in response to a retransmitted flight from the
         peer".  Our @e resend_task would get there on its own eventually;
         doing it here converges at the pace of the peer's timer instead of
         ours, and both are bounded by RESEND_MAX_TRIES. */
      GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                  "ResponderHello repeated by `%s', resending InitiatorDone\n",
                  GNUNET_i2s (&kx->peer));
      GNUNET_STATISTICS_update (GSC_stats,
                                gettext_noop (
                                  "# ResponderHello retransmissions received"),
                                1,
                                GNUNET_NO);
      if (NULL != kx->resend_env)
        GNUNET_MQ_send_copy (kx->mq,
                             kx->resend_env);
      GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
      return;
    }
    /* Outside of that state there is no handshake this message could
       belong to.  In particular @e transcript_hash_ctx is then NULL, and
       #GNUNET_CRYPTO_hash_context_copy() dereferences its argument -- so
       a peer could crash us by sending a ResponderHello at any other
       time.  Note that @e resend_task and @e resend_env below belong to
       the exchange we *are* in the middle of and must not be cleared
       before this point either. */
    GNUNET_break_op (0);
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "Unexpected ResponderHello in state %d, ignoring\n",
                kx->status);
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  /* From here on this is the hello we answer; recognising a retransmission
     of it is what lets us resend our InitiatorDone above instead of
     dropping the peer's flight on the floor. */
  kx->rh_hash = rh_hash;
  GNUNET_assert (NULL != kx->transcript_hash_ctx);
  hc = GNUNET_CRYPTO_hash_context_copy (kx->transcript_hash_ctx);
  if (NULL != kx->resend_task)
  {
    GNUNET_SCHEDULER_cancel (kx->resend_task);
    kx->resend_task = NULL;
  }
  if (NULL != kx->resend_env)
  {
    GNUNET_MQ_discard (kx->resend_env);
    kx->resend_env = NULL;
  }

  /* Feed ResponderHello header through pk_e into transcript → T(pk_e_R) */
  GNUNET_CRYPTO_hash_context_read (hc,
                                   rhm_e,
                                   offsetof (struct ResponderHello, sig_R));
  snapshot_transcript (hc, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(pk_e_R): `%s'\n",
              GNUNET_h2s (&transcript));
#endif

  /* DHE <- ECDH(sk_e, pk_e_R) */
  if (GNUNET_OK !=
      GNUNET_CRYPTO_ecc_ecdh (&kx->sk_e, &rhm_e->pk_e, &dhe))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "ECDH failed for ResponderHello from `%s'\n",
                GNUNET_i2s (&kx->peer));
    GNUNET_CRYPTO_hash_context_abort (hc);
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }

  /* Derive ES, HS, *HTS */
  derive_es (&es);
  derive_hs (&es, &dhe, &hs);
  derive_rhts (&transcript, &hs, &rhts);
  derive_ihts (&transcript, &hs, &ihts);

  /* Verify sig_R against pk_R (the responder identity, as known from the
   * transport) over Transcript-Hash(T(pk_e_R)). */
  if (GNUNET_OK !=
      verify_ephemeral (&transcript,
                        SIG_R_CONTEXT_STR,
                        &rhm_e->sig_R,
                        &kx->peer.public_key))
  {
    GNUNET_break_op (0);
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "Could not verify sig_R from `%s'\n",
                GNUNET_i2s (&kx->peer));
    GNUNET_CRYPTO_hash_context_abort (hc);
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    restart_kx (kx);
    return;
  }

  /* Feed sig_R into transcript → T(sig_R) */
  GNUNET_CRYPTO_hash_context_read (hc,
                                   &rhm_e->sig_R,
                                   sizeof (rhm_e->sig_R));

  /* Decrypt {pc_R, svcinfo_R} with RHTS seq 0 */
  derive_per_message_secrets (&rhts, 0, enc_key, enc_nonce);
  {
    unsigned long long int pt_len;
    unsigned char *finished_ct;
    size_t payload_ct_len = ntohs (rhm_e->header.size)
                            - sizeof (*rhm_e)          /* plaintext header */
                            - sizeof (struct GNUNET_HashCode)
                            - AEAD_TAG_BYTES;           /* finished_R ct */
    unsigned char rhp_buf[payload_ct_len - AEAD_TAG_BYTES];

    pt_len = payload_ct_len - AEAD_TAG_BYTES;
    if (pt_len < sizeof (struct ResponderHelloPayload))
    {
      GNUNET_break_op (0);
      GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                  "ResponderHello from `%s' too short\n",
                  GNUNET_i2s (&kx->peer));
      GNUNET_CRYPTO_hash_context_abort (hc);
      GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
      return;
    }
    ret = crypto_aead_xchacha20poly1305_ietf_decrypt (
      rhp_buf,                     /* m */
      NULL,                       /* mlen_p */
      NULL,                       /* nsec */
      (unsigned char *) &rhm_e[1], /* c */
      payload_ct_len,             /* clen */
      NULL, 0,                    /* ad, adlen */
      enc_nonce,                  /* npub */
      enc_key);                   /* k */
    if (0 != ret)
    {
      GNUNET_log (DECRYPTION_FAILURES_LOG_LEVEL,
                  "Something went wrong decrypting: %d\n", ret);
      GNUNET_CRYPTO_hash_context_abort (hc);
      GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
      return;
    }
    /* Feed pc_R + svcinfo_R (plaintext) into transcript → T(svcinfo_R) */
    GNUNET_CRYPTO_hash_context_read (hc, rhp_buf, pt_len);
    snapshot_transcript (hc, &transcript);
#if DEBUG_KX
    GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                "Transcript snapshot T(svcinfo_R): `%s'\n",
                GNUNET_h2s (&transcript));
#endif

    /* Decrypt {finished_R} with RHTS seq 1 */
    derive_per_message_secrets (&rhts, 1, enc_key, enc_nonce);
    finished_ct = (unsigned char *) &rhm_e[1] + payload_ct_len;
    {
      struct GNUNET_HashCode decrypted_finish;
      struct GNUNET_HashCode expected_finish;

      ret = crypto_aead_xchacha20poly1305_ietf_decrypt (
        (unsigned char *) &decrypted_finish,
        NULL, NULL,
        finished_ct,
        sizeof (decrypted_finish) + AEAD_TAG_BYTES,
        NULL, 0,
        enc_nonce, enc_key);
      if (0 != ret)
      {
        GNUNET_log (DECRYPTION_FAILURES_LOG_LEVEL,
                    "Something went wrong decrypting finished field: %d\n", ret)
        ;
        GNUNET_CRYPTO_hash_context_abort (hc);
        GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
        return;
      }
      /* Generate and verify finished_R = HMAC(fk_R, T(svcinfo_R)) */
      generate_responder_finished (&transcript, &rhts, &expected_finish);
      if (0 != GNUNET_memcmp_priv (&decrypted_finish,
                                   &expected_finish))
      {
        GNUNET_break_op (0);
        GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                    "Could not verify \"responder finished\" from `%s'\n",
                    GNUNET_i2s (&kx->peer));
        GNUNET_CRYPTO_hash_context_abort (hc);
        GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
        restart_kx (kx);
        return;
      }
      /* Feed finished_R (plaintext) into transcript → T(finished_R) */
      GNUNET_CRYPTO_hash_context_read (hc, &decrypted_finish,
                                       sizeof (decrypted_finish));
    }
  }

  /* Derive MS and RATS_0 (their_ats[0]) */
  derive_ms (&hs, &ms);
  snapshot_transcript (hc, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(finished_R): `%s'\n",
              GNUNET_h2s (&transcript));
#endif

  /* Lock transcript and secrets into kx */
  GNUNET_CRYPTO_hash_context_abort (kx->transcript_hash_ctx);
  kx->transcript_hash_ctx = hc;
  kx->handshake_secret = hs;
  kx->rhts = rhts;
  kx->ihts = ihts;
  kx->master_secret = ms;

  /* Derive RATS_0 (their_ats[0]) from MS and T(finished_R) */
  derive_initial_ats (&transcript, &ms, ROLE_RESPONDER, &kx->their_ats[0]);
  for (int i = 0; i < MAX_EPOCHS - 1; i++)
  {
    derive_next_ats (&kx->their_ats[i],
                     &kx->their_ats[i + 1]);
  }
  kx->their_max_epoch = MAX_EPOCHS - 1;

  handle_responder_hello_cont (kx);
}


/**
 * Handle InitiatorDone message
 * @param cls key exchange info
 * @param idm_e InitiatorDone message
 */
static void
handle_initiator_done (void *cls, const struct InitiatorDone *idm_e)
{
  struct GSC_KeyExchangeInfo *kx = cls;
  struct GNUNET_HashCode decrypted_finish;
  struct GNUNET_HashCode expected_finish;
  struct GNUNET_HashCode transcript;
  struct GNUNET_ShortHashCode their_ats;
  unsigned char enc_key[AEAD_KEY_BYTES];
  unsigned char enc_nonce[AEAD_NONCE_BYTES];
  struct ConfirmationAck ack_r;
  int8_t ret;

  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "Received InitiatorDone: %d %d\n", kx->
              role, kx->status);
  if (ROLE_INITIATOR == kx->role)
  {
    GNUNET_break_op (0);
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "I am the initiator! Tearing down...\n");
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  if (GNUNET_CORE_KX_STATE_RESPONDER_CONNECTED == kx->status)
  {
    /* The initiator did not see our ACK and is resending (it
       tries #RESEND_MAX_TRIES times).  Our handshake secrets are gone --
       #cleanup_handshake_secrets() zeroed @e ihts -- so verifying this
       message again is not possible and would only look like a decryption
       failure.  Send what the initiator is actually missing instead. */
    GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                "InitiatorDone repeated by `%s', resending our Ack\n",
                GNUNET_i2s (&kx->peer));
    ack_r.header.type = htons (GNUNET_MESSAGE_TYPE_CORE_ACK);
    ack_r.header.size = htons (sizeof ack_r);
    GSC_KX_encrypt_and_transmit (kx,
                                 &ack_r,
                                 sizeof ack_r);
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  if (GNUNET_CORE_KX_STATE_RESPONDER_HELLO_SENT != kx->status)
  {
    /* We have no handshake state this message could be checked against.
       Note that @e resend_task and @e resend_env below belong to whatever
       exchange we *are* in the middle of, so they must not be cleared
       before this point. */
    GNUNET_break_op (0);
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "Unexpected InitiatorDone in state %d, ignoring\n",
                kx->status);
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  if (NULL != kx->resend_task)
  {
    GNUNET_SCHEDULER_cancel (kx->resend_task);
    kx->resend_task = NULL;
  }
  if (NULL != kx->resend_env)
  {
    GNUNET_MQ_discard (kx->resend_env);
    kx->resend_env = NULL;
  }

  /* Verify sig_I against pk_I (the initiator identity, as known from the
   * transport) over Transcript-Hash(T(finished_R)).
   * The transcript is at T(finished_R) (left there by send_responder_hello). */
  snapshot_transcript (kx->transcript_hash_ctx, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(finished_R): `%s'\n",
              GNUNET_h2s (&transcript));
#endif
  if (GNUNET_OK !=
      verify_ephemeral (&transcript,
                        SIG_I_CONTEXT_STR,
                        &idm_e->sig_I,
                        &kx->peer.public_key))
  {
    GNUNET_break_op (0);
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "Could not verify sig_I from `%s'\n",
                GNUNET_i2s (&kx->peer));
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }

  /* Feed header+reserved+sig_I into transcript → T(sig_I) */
  GNUNET_CRYPTO_hash_context_read (kx->transcript_hash_ctx,
                                   idm_e,
                                   offsetof (struct InitiatorDone, finished));
  snapshot_transcript (kx->transcript_hash_ctx, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(sig_I): `%s'\n",
              GNUNET_h2s (&transcript));
#endif

  /* Decrypt {finished_I} with IHTS seq 0 */
  derive_per_message_secrets (&kx->ihts, 0, enc_key, enc_nonce);
  ret = crypto_aead_xchacha20poly1305_ietf_decrypt (
    (unsigned char *) &decrypted_finish,     /* m */
    NULL,                                     /* mlen_p */
    NULL,                                     /* nsec */
    (unsigned char *) &idm_e->finished,       /* c */
    sizeof (decrypted_finish) + AEAD_TAG_BYTES, /* clen */
    NULL, 0,                                  /* ad, adlen */
    enc_nonce,                                /* npub */
    enc_key);                                 /* k */
  if (0 != ret)
  {
    GNUNET_log (DECRYPTION_FAILURES_LOG_LEVEL,
                "Something went wrong decrypting: %d\n", ret);
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }

  /* Generate and verify finished_I = HMAC(fk_I, T(sig_I)), fk_I from IHTS */
  generate_initiator_finished (&transcript,
                               &kx->ihts,
                               &expected_finish);
  if (0 != GNUNET_memcmp_priv (&decrypted_finish, &expected_finish))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Could not verify \"initiator finished\" hash.\n");
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Want: `%s'\n",
                GNUNET_h2s (&expected_finish));
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Have: `%s'\n",
                GNUNET_h2s (&decrypted_finish));
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Transcript `%s'\n",
                GNUNET_h2s (&transcript));
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }

  /* Feed finished_I (plaintext) into transcript → T(finished_I) */
  GNUNET_CRYPTO_hash_context_read (kx->transcript_hash_ctx,
                                   &decrypted_finish,
                                   sizeof (decrypted_finish));
  snapshot_transcript (kx->transcript_hash_ctx, &transcript);
#if DEBUG_KX
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Transcript snapshot T(finished_I): `%s'\n",
              GNUNET_h2s (&transcript));
#endif

  /* Derive IATS_0 (their_ats) from MS and T(finished_I) */
  derive_initial_ats (&transcript,
                      &kx->master_secret,
                      ROLE_INITIATOR,
                      &their_ats);
  GNUNET_memcpy (&kx->their_ats[0],
                 &their_ats,
                 sizeof their_ats);
  /**
   * FIXME we do not really have to calculate all this now
   */
  for (int i = 0; i < MAX_EPOCHS - 1; i++)
  {
    derive_next_ats (&kx->their_ats[i],
                     &kx->their_ats[i + 1]);
  }
  kx->status = GNUNET_CORE_KX_STATE_RESPONDER_CONNECTED;
  kx->current_epoch_expiration =
    GNUNET_TIME_relative_to_absolute (EPOCH_EXPIRATION);
  cleanup_handshake_secrets (kx);
  monitor_notify_all (kx);
  /* @e sig_I and @e finished_I have verified.  RFC 9147, Section 5.11: the
     peer has now "demonstrated reachability [...] by completing a complete
     handshake including delivering a verifiable Finished message", so this
     is the point -- and the only point -- at which the old association may
     be destroyed.  #handle_initiator_hello() deliberately left it running.
     GSC_SESSIONS_create() puts into @e sessions with
     #GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_ONLY under a
     GNUNET_assert(), so a leftover session is not merely untidy. */
  GSC_SESSIONS_end (&kx->peer);
  if (NULL != kx->heartbeat_task)
  {
    GNUNET_SCHEDULER_cancel (kx->heartbeat_task);
    kx->heartbeat_task = NULL;
  }
  /* #handle_responder_hello_cont() starts the initiator at epoch 0 and we
     have to agree: on a kx that had an association before, these still hold
     the predecessor's values, and none of them was ever reset here. */
  kx->current_epoch = 0;
  kx->their_max_epoch = 0;
  kx->current_sqn = 1;
  replay_reset_all (kx);
  kx->association_up = GNUNET_YES;
  GSC_SESSIONS_create (&kx->peer, kx, kx->class);
  update_timeout (kx);
  ack_r.header.type = htons (GNUNET_MESSAGE_TYPE_CORE_ACK);
  ack_r.header.size = htons (sizeof ack_r);
  GSC_KX_encrypt_and_transmit (kx,
                               &ack_r,
                               sizeof ack_r);

  GNUNET_TRANSPORT_core_receive_continue (transport,
                                          &kx->peer);
}


/**
 * Check an incoming encrypted message before handling it
 * @param cls key exchange info
 * @param m the encrypted message
 */
static int
check_encrypted_message (void *cls, const struct EncryptedMessage *m)
{
  uint16_t size = ntohs (m->header.size) - sizeof(*m);

  // TODO check (see check_encrypted ())
  //       - check epoch
  //       - check sequence number
  if (size < sizeof(struct GNUNET_MessageHeader))
  {
    GNUNET_break_op (0);
    return GNUNET_SYSERR;
  }
  return GNUNET_OK;
}


/**
 * Handle a key update
 * @param cls key exchange info
 * @param m KeyUpdate message
 */
static void
handle_heartbeat (struct GSC_KeyExchangeInfo *kx,
                  const struct Heartbeat *m)
{
  struct GNUNET_ShortHashCode new_ats;
  struct ConfirmationAck ack;

  if (m->flags & GSC_HEARTBEAT_KEY_UPDATE_REQUESTED)
  {
    if (kx->current_epoch == UINT64_MAX)
    {
      GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                  "Max epoch reached (you probably will never see this)\n");
    }
    else
    {
      kx->current_epoch++;
      kx->current_epoch_expiration =
        GNUNET_TIME_relative_to_absolute (EPOCH_EXPIRATION);
      kx->current_sqn = 0;
      derive_next_ats (&kx->current_ats,
                       &new_ats);
      memcpy (&kx->current_ats,
              &new_ats,
              sizeof new_ats);
    }
  }
  update_timeout (kx);
  ack.header.type = htons (GNUNET_MESSAGE_TYPE_CORE_ACK);
  ack.header.size = htons (sizeof ack);
  GSC_KX_encrypt_and_transmit (kx,
                               &ack,
                               sizeof ack);
  /* NOTE: no GNUNET_TRANSPORT_core_receive_continue() here.  We are called
     from #handle_encrypted_message(), which owns the message and issues
     exactly one call for it. */
}


static enum GNUNET_GenericReturnValue
check_if_ack_or_heartbeat (struct GSC_KeyExchangeInfo *kx,
                           const char *buf,
                           size_t buf_len)
{
  struct GNUNET_MessageHeader *msg;
  struct ConfirmationAck *ack;
  struct Heartbeat *hb;

  if (sizeof *msg > buf_len)
    return GNUNET_NO;
  msg = (struct GNUNET_MessageHeader*) buf;
  if (GNUNET_MESSAGE_TYPE_CORE_ACK == ntohs (msg->type))
  {
    ack = (struct ConfirmationAck *) buf;
    if (sizeof *ack != ntohs (ack->header.size))
      return GNUNET_NO;
  }
  else if  (GNUNET_MESSAGE_TYPE_CORE_HEARTBEAT == ntohs (msg->type))
  {
    hb = (struct Heartbeat*) buf;
    if (sizeof *hb != ntohs (hb->header.size))
      return GNUNET_NO;
    handle_heartbeat (kx, hb);
  }
  else
  {
    return GNUNET_NO;
  }

  /**
   * Waiting for ACK or heartbeat
   */
  if (kx->status == GNUNET_CORE_KX_STATE_INITIATOR_DONE_SENT)
  {
    GSC_SESSIONS_create (&kx->peer, kx, kx->class);
    kx->status = GNUNET_CORE_KX_STATE_INITIATOR_CONNECTED;
    kx->current_epoch_expiration =
      GNUNET_TIME_relative_to_absolute (EPOCH_EXPIRATION);
    cleanup_handshake_secrets (kx);
    if (NULL != kx->resend_task)
      GNUNET_SCHEDULER_cancel (kx->resend_task);
    kx->resend_task = NULL;
    if (NULL != kx->resend_env)
      GNUNET_MQ_discard (kx->resend_env);
    kx->resend_env = NULL;
    monitor_notify_all (kx);
  }
  update_timeout (kx);

  return GNUNET_YES;
}


/**
 * handle an encrypted message
 * @param cls key exchange info
 * @param m encrypted message
 */
static void
handle_encrypted_message (void *cls, const struct EncryptedMessage *m)
{
  struct GSC_KeyExchangeInfo *kx = cls;
  uint16_t size = ntohs (m->header.size);
  char buf[size - sizeof (*m)] GNUNET_ALIGN;
  unsigned char seq_enc_k[crypto_stream_chacha20_ietf_KEYBYTES];
  const unsigned char *seq_enc_nonce;
  unsigned char enc_key[AEAD_KEY_BYTES];
  unsigned char enc_nonce[AEAD_NONCE_BYTES];
  struct GNUNET_ShortHashCode new_ats[MAX_EPOCHS];
  uint32_t seq_enc_ctr;
  uint64_t epoch;
  uint64_t m_seq;
  uint64_t m_seq_nbo;
  uint64_t c_len;
  int8_t ret;

  // TODO look at handle_encrypted
  //       - statistics

  /* The record layer answers to @e association_up, not to @e status: a
     handshake may be in flight over an association that is still live
     (RFC 9147, Section 5.11), and records of the old epoch have to keep
     being deprotected while it is.  Conversely a record we have no keys
     for is simply an invalid record -- RFC 9147, Section 4.5.2: "In
     general, invalid records SHOULD be silently discarded, thus preserving
     the association" -- so it must not end a session or restart anything.
     If we are idle it does tell us the peer believes in an association we
     do not have, which is worth one exchange. */
  if (GNUNET_YES != kx->association_up)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                "Discarding record from `%s': no keys for epoch %" PRIu64 "\n",
                GNUNET_i2s (&kx->peer),
                GNUNET_ntohll (m->epoch));
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    if (GNUNET_CORE_KX_STATE_DOWN == kx->status)
      restart_kx (kx);
    return;
  }
  epoch = GNUNET_ntohll (m->epoch);
  /**
   * Derive temporarily as we want to discard on
   * decryption failure(s)
   */
  memcpy (new_ats,
          kx->their_ats,
          MAX_EPOCHS * sizeof (struct GNUNET_ShortHashCode));
  // FIXME here we could introduce logic that sends heartbeats
  // with key update request if we have not seen a new
  // epoch after a while (e.g. EPOCH_EXPIRATION)
  if (kx->their_max_epoch < epoch)
  {
    /**
     * Prevent DoS
     * FIXME maybe requires its own limit.
     */
    if ((epoch - kx->their_max_epoch) > 2 * MAX_EPOCHS)
    {
      /* @e epoch is plaintext and not covered by the AEAD tag, so this is
         reached by a single flipped bit as readily as by a peer that really
         did skip ahead.  Drop the message like the "too old" case below
         does; tearing the session down here means one unauthenticated
         header field costs a full re-handshake. */
      GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                  "Epoch %" PRIu64 " is too new, will not decrypt...\n",
                  epoch);
      GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
      return;
    }
    for (uint64_t i = kx->their_max_epoch; i < epoch; i++)
    {
      derive_next_ats (&new_ats[i % MAX_EPOCHS],
                       &new_ats[(i + 1) % MAX_EPOCHS]);
      /* This slot of the ring now holds a different key, so the window
         that went with the old one no longer means anything. */
      replay_reset (kx, i + 1);
    }
  }
  else if ((kx->their_max_epoch - epoch) > MAX_EPOCHS)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "Epoch %" PRIu64 " is too old, cannot decrypt...\n",
                epoch);
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  derive_sn (
    &new_ats[epoch % MAX_EPOCHS],
    seq_enc_k,
    sizeof seq_enc_k);
  /* compute the sequence number */
  seq_enc_ctr = *((uint32_t*) m->tag);
  seq_enc_nonce = &m->tag[sizeof (uint32_t)];
#if DEBUG_KX
  GNUNET_print_bytes (&new_ats[epoch % MAX_EPOCHS],
                      sizeof (struct GNUNET_ShortHashCode),
                      8,
                      GNUNET_NO);
  GNUNET_print_bytes (seq_enc_k,
                      sizeof seq_enc_k,
                      8,
                      GNUNET_NO);
  GNUNET_print_bytes ((char*) &seq_enc_ctr,
                      sizeof seq_enc_ctr,
                      8,
                      GNUNET_NO);
#endif
  crypto_stream_chacha20_ietf_xor_ic (
    (unsigned char*) &m_seq_nbo,
    (unsigned char*) &m->sequence_number,
    sizeof (uint64_t),
    seq_enc_nonce,
    ntohl (seq_enc_ctr),
    seq_enc_k);
  m_seq = GNUNET_ntohll (m_seq_nbo);
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Received encrypted message in epoch %" PRIu64
              " with E(SQN=%" PRIu64 ")=%" PRIu64
              "\n",
              epoch,
              m_seq,
              m->sequence_number);
  /* RFC 9147, Section 4.5.1.  Cheap enough to do before deprotection, and
     doing it first means a flood of replayed records costs no AEAD work.
     The window itself is only moved once the record verifies, below. */
  if (GNUNET_OK != replay_check (kx, epoch, m_seq))
  {
    GNUNET_STATISTICS_update (GSC_stats,
                              gettext_noop ("# replayed records discarded"),
                              1,
                              GNUNET_NO);
    GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                "Discarding replayed record %" PRIu64 "/%" PRIu64
                " from `%s'\n",
                epoch,
                m_seq,
                GNUNET_i2s (&kx->peer));
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  /* We are the initiator and as we are going to receive,
   * we are using the responder key material */
  derive_per_message_secrets (&new_ats[epoch % MAX_EPOCHS],
                              m_seq,
                              enc_key,
                              enc_nonce);
  // TODO checking sequence numbers - handle the case of out-of-sync messages!
  // for now only decrypt the payload
  // TODO encrypt other fields, too!
  // TODO
  // c_len = size - offsetof ();
  c_len = size - sizeof (struct EncryptedMessage);
  ret = crypto_aead_xchacha20poly1305_ietf_decrypt_detached (
    (unsigned char*) buf,   // m - plain message
    NULL,                                   // nsec - unused
    (unsigned char*) &m[1],                 // c - ciphertext
    c_len,                                  // clen
    (const unsigned char*) &m->tag,         // mac
    NULL,                                   // ad - additional data TODO
    0,                                      // adlen
    enc_nonce,           // npub
    enc_key          // k
    );
  if (0 != ret)
  {
    /* RFC 9147, Section 4.5.2: "invalid records SHOULD be silently
       discarded, thus preserving the association; however, an error MAY be
       logged for diagnostic purposes."  Not a protocol violation on the
       peer's part either -- anything at all can arrive here -- so no
       GNUNET_break_op(). */
    GNUNET_STATISTICS_update (GSC_stats,
                              gettext_noop ("# invalid records discarded"),
                              1,
                              GNUNET_NO);
    GNUNET_log (GNUNET_ERROR_TYPE_INFO,
                "Discarding record %" PRIu64 "/%" PRIu64 " from `%s':"
                " does not deprotect\n",
                epoch,
                m_seq,
                GNUNET_i2s (&kx->peer));
    GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
    return;
  }
  /* Deprotected, so the record is authentic and everything derived from it
     may now be committed: the epoch ring, the anti-replay window (RFC 9147,
     Section 4.5.1: "The window MUST NOT be updated due to a received record
     until that record has been deprotected successfully") and @e timeout.
     @e timeout is the only liveness signal CORE has and is what
     `gnunet-core -m' reports, so refreshing it any earlier would let
     anything merely shaped like a record keep a session nominally alive. */
  /* Only ever forward: @e their_max_epoch is the *highest* epoch we have
     seen, and the ratchet above keys off it.  A record that was merely
     reordered across an epoch boundary -- entirely normal, the peer starts
     the new epoch at sequence number 0 while the old one is still in flight
     -- used to pull it back, so the next record of the newer epoch looked
     like a fresh advance and ran the loop again, wiping that epoch's
     anti-replay window (RFC 9147, Section 4.5.1) every single time. */
  if (kx->their_max_epoch < epoch)
    kx->their_max_epoch = epoch;
  memcpy (&kx->their_ats,
          new_ats,
          MAX_EPOCHS * sizeof (struct GNUNET_ShortHashCode));
  replay_commit (kx, epoch, m_seq);
  update_timeout (kx);

  if (GNUNET_NO == check_if_ack_or_heartbeat (kx,
                                              buf,
                                              sizeof buf))
  {
    if (kx->status == GNUNET_CORE_KX_STATE_INITIATOR_DONE_SENT)
    {
      GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                  "Dropping message as we are still waiting for handshake ACK\n");
      GNUNET_break_op (0);
      GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
      return;
    }
    if (GNUNET_OK !=
        GNUNET_MST_from_buffer (kx->mst,
                                buf,
                                sizeof buf,
                                GNUNET_YES,
                                GNUNET_NO))
      GNUNET_break_op (0);
  }
  GNUNET_TRANSPORT_core_receive_continue (transport, &kx->peer);
}


/**
 * Function called by transport telling us that a peer
 * disconnected.
 * Stop key exchange with the given peer.  Clean up key material.
 *
 * @param cls closure
 * @param peer the peer that disconnected
 * @param handler_cls the `struct GSC_KeyExchangeInfo` of the peer
 */
static void
handle_transport_notify_disconnect (void *cls,
                                    const struct GNUNET_PeerIdentity *peer,
                                    void *handler_cls)
{
  struct GSC_KeyExchangeInfo *kx = handler_cls;
  (void) cls;

  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Peer `%s' disconnected from us.\n",
              GNUNET_i2s (&kx->peer));
  GSC_SESSIONS_end (&kx->peer);
  GNUNET_STATISTICS_update (GSC_stats,
                            gettext_noop ("# key exchanges stopped"),
                            1,
                            GNUNET_NO);
  if (NULL != kx->resend_task)
  {
    GNUNET_SCHEDULER_cancel (kx->resend_task);
    kx->resend_task = NULL;
  }
  if (NULL != kx->resend_env)
  {
    GNUNET_MQ_discard (kx->resend_env);
    kx->resend_env = NULL;
  }
  if (NULL != kx->heartbeat_task)
  {
    GNUNET_SCHEDULER_cancel (kx->heartbeat_task);
    kx->heartbeat_task = NULL;
  }
  kx->status = GNUNET_CORE_KX_PEER_DISCONNECT;
  monitor_notify_all (kx);
  if (kx->transcript_hash_ctx)
  {
    GNUNET_CRYPTO_hash_context_abort (kx->transcript_hash_ctx);
    kx->transcript_hash_ctx = NULL;
  }
  GNUNET_CONTAINER_DLL_remove (kx_head, kx_tail, kx);
  GNUNET_MST_destroy (kx->mst);
  GNUNET_free (kx);
}


static void
resend_initiator_hello (void *cls)
{
  struct GSC_KeyExchangeInfo *kx = cls;

  kx->resend_task = NULL;
  if (0 == kx->resend_tries_left)
  {
    /* The InitiatorHello we keep repeating carries the ephemeral public key
       generated by #send_initiator_hello(), and only #restart_kx() ever
       generates a new one.  Retrying the same message forever therefore
       never recovers from a responder that has dropped the exchange -- it
       just keeps a retransmit timer running against a peer that is not
       answering.  Give up like #resend_responder_hello() and
       #resend_initiator_done() do and start a fresh exchange. */
    GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                "InitiatorHello not answered by `%s', restarting KX\n",
                GNUNET_i2s (&kx->peer));
    restart_kx (kx);
    return;
  }
  kx->resend_tries_left--;
  GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
              "Resending InitiatorHello. Retries left: %u\n",
              kx->resend_tries_left);
  GNUNET_MQ_send_copy (kx->mq, kx->resend_env);
  schedule_resend (kx, &resend_initiator_hello);
}


/**
 * Send initiator hello (flight 1, plaintext).
 *
 * The InitiatorHello carries the initiator's ephemeral X25519 public key,
 * a nonce, and the hash of the responder's peer identity.  It is not
 * encrypted: with a signed ephemeral key exchange there is no static
 * secret to protect it with, and the fields it carries are not secret.
 * The initiator is authenticated by sig_I in the InitiatorDone.
 *
 * @param kx key exchange context
 */
static void
send_initiator_hello (struct GSC_KeyExchangeInfo *kx)
{
  struct GNUNET_MQ_Envelope *env;
  struct InitiatorHello *ihm;

  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG, "Send InitiatorHello: %d %d\n", kx->role,
              kx->status);
  GNUNET_assert (NULL == kx->transcript_hash_ctx);
  kx->transcript_hash_ctx = GNUNET_CRYPTO_hash_context_start ();
  GNUNET_assert (NULL != kx->transcript_hash_ctx);

  /* Generate ephemeral X25519 key pair */
  GNUNET_CRYPTO_ecdhe_key_create (&kx->sk_e);
  GNUNET_CRYPTO_ecdhe_key_get_public (&kx->sk_e, &kx->pk_e);

  env = GNUNET_MQ_msg (ihm, GNUNET_MESSAGE_TYPE_CORE_INITIATOR_HELLO);
  ihm->r_I = GNUNET_CRYPTO_random_u64 (UINT64_MAX);
  GNUNET_memcpy (&ihm->pk_e, &kx->pk_e, sizeof (kx->pk_e));
  GNUNET_CRYPTO_hash (&kx->peer,
                      sizeof (struct GNUNET_PeerIdentity),
                      &ihm->h_pk_R);

  /* Feed the InitiatorHello (plaintext) into the transcript */
  GNUNET_CRYPTO_hash_context_read (kx->transcript_hash_ctx,
                                   ihm,
                                   sizeof (*ihm));

  kx->status = GNUNET_CORE_KX_STATE_INITIATOR_HELLO_SENT;
  monitor_notify_all (kx);
  GNUNET_MQ_send_copy (kx->mq, env);
  kx->resend_env = env;
  start_resend (kx, &resend_initiator_hello);
}


/**
 * Move to the next epoch if the current one is exhausted.
 *
 * @param kx key exchange to check
 * @return #GNUNET_OK if @a kx may be used to send, #GNUNET_SYSERR if the
 *         association had to be torn down instead
 */
static enum GNUNET_GenericReturnValue
check_rekey (struct GSC_KeyExchangeInfo *kx)
{
  struct GNUNET_ShortHashCode new_ats;

  if ((UINT64_MAX == kx->current_sqn) ||
      (GNUNET_TIME_absolute_is_past (kx->current_epoch_expiration)))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                "Epoch expiration %" PRIu64 " SQN %" PRIu64
                ", incrementing epoch...\n",
                kx->current_epoch_expiration.abs_value_us,
                kx->current_sqn);
    if (UINT64_MAX == kx->current_epoch)
    {
      /* RFC 9147, Section 6.1: "Implementations MUST NOT allow the epoch to
         wrap, but instead MUST establish a new association, terminating the
         old association".  This used to be a GNUNET_assert(). */
      GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                  "Epoch exhausted for `%s', starting a new association\n",
                  GNUNET_i2s (&kx->peer));
      restart_kx (kx);
      return GNUNET_SYSERR;
    }
    kx->current_epoch++;
    kx->current_epoch_expiration =
      GNUNET_TIME_relative_to_absolute (EPOCH_EXPIRATION);
    kx->current_sqn = 0;
    derive_next_ats (&kx->current_ats,
                     &new_ats);
    memcpy (&kx->current_ats,
            &new_ats,
            sizeof new_ats);
  }
  return GNUNET_OK;
}


/**
 * Encrypt and transmit payload
 * @param kx key exchange info
 * @param payload the payload
 * @param payload_size size of the payload
 */
void
GSC_KX_encrypt_and_transmit (struct GSC_KeyExchangeInfo *kx,
                             const void *payload,
                             size_t payload_size)
{
  struct GNUNET_MQ_Envelope *env;
  struct EncryptedMessage *encrypted_msg;
  unsigned char enc_key[AEAD_KEY_BYTES];
  unsigned char enc_nonce[AEAD_NONCE_BYTES];
  unsigned char seq_enc_k[crypto_stream_chacha20_ietf_KEYBYTES];
  uint64_t sqn;
  uint64_t epoch;
  int8_t ret;

  encrypted_msg = NULL;

  if (GNUNET_YES != kx->association_up)
  {
    /* No application traffic keys installed -- there is nothing to protect
       this with.  Callers reach this through a session, which only exists
       while the association does, so this is a should-not-happen. */
    GNUNET_break (0);
    return;
  }
  if (GNUNET_OK != check_rekey (kx))
    return;     /* association was torn down, @e current_ats is gone */
  sqn = kx->current_sqn;
  epoch = kx->current_epoch;
  /* We are the sender and as we are going to send,
   * we are using the initiator key material */
  derive_per_message_secrets (&kx->current_ats,
                              sqn,
                              enc_key,
                              enc_nonce);
  kx->current_sqn++;
  derive_sn (&kx->current_ats,
             seq_enc_k,
             sizeof seq_enc_k);
  env = GNUNET_MQ_msg_extra (encrypted_msg,
                             payload_size,
                             GNUNET_MESSAGE_TYPE_CORE_ENCRYPTED_MESSAGE_CAKE);
  // only encrypt the payload for now
  // TODO encrypt other fields as well
  ret = crypto_aead_xchacha20poly1305_ietf_encrypt_detached (
    (unsigned char*) &encrypted_msg[1],     // c - resulting ciphertext
    (unsigned char*) &encrypted_msg->tag,     // mac - resulting mac/tag
    NULL,     // maclen
    (unsigned char*) payload,     // m - plain message
    payload_size,     // mlen
    NULL,     // ad - additional data TODO also cover the unencrypted part (epoch)
    0,     // adlen
    NULL,     // nsec - unused
    enc_nonce,     // npub nonce
    enc_key     // k - key
    );
  if (0 != ret)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Something went wrong encrypting message\n");
    GNUNET_assert (0);
  }
  {
    /* compute the sequence number */
    unsigned char *seq_enc_nonce;
    uint64_t seq_nbo;
    uint32_t seq_enc_ctr;

    seq_nbo = GNUNET_htonll (sqn);
    seq_enc_ctr = *((uint32_t*) encrypted_msg->tag);
    seq_enc_nonce = &encrypted_msg->tag[sizeof (uint32_t)];
    crypto_stream_chacha20_ietf_xor_ic (
      (unsigned char*) &encrypted_msg->sequence_number,
      (unsigned char*) &seq_nbo,
      sizeof seq_nbo,
      seq_enc_nonce,
      ntohl (seq_enc_ctr),
      seq_enc_k);
#if DEBUG_KX
    GNUNET_print_bytes (seq_enc_k,
                        sizeof seq_enc_k,
                        8,
                        GNUNET_NO);
    GNUNET_print_bytes ((char*) &seq_enc_ctr,
                        sizeof seq_enc_ctr,
                        8,
                        GNUNET_NO);
#endif
    GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
                "Sending encrypted message with E(SQN=%" PRIu64 ")=%" PRIu64
                "\n",
                sqn,
                encrypted_msg->sequence_number);
  }
  encrypted_msg->epoch = GNUNET_htonll (epoch);

  // TODO actually copy payload
  GNUNET_MQ_send (kx->mq, env);
}


void
GSC_KX_start (void)
{
  const struct GNUNET_PeerIdentity *my_identity;
  struct GNUNET_MQ_MessageHandler handlers[] = {
    GNUNET_MQ_hd_fixed_size (initiator_hello,
                             GNUNET_MESSAGE_TYPE_CORE_INITIATOR_HELLO,
                             struct InitiatorHello,
                             NULL),
    GNUNET_MQ_hd_fixed_size (initiator_done,
                             GNUNET_MESSAGE_TYPE_CORE_INITIATOR_DONE,
                             struct InitiatorDone,
                             NULL),
    GNUNET_MQ_hd_var_size (responder_hello,
                           GNUNET_MESSAGE_TYPE_CORE_RESPONDER_HELLO,
                           struct ResponderHello,
                           NULL),
    GNUNET_MQ_hd_var_size   (encrypted_message, // TODO rename?
                             GNUNET_MESSAGE_TYPE_CORE_ENCRYPTED_MESSAGE_CAKE,  // TODO rename!
                             struct EncryptedMessage,
                             NULL),
    GNUNET_MQ_handler_end ()
  };

  my_identity = GNUNET_PILS_get_identity (GSC_pils);
  GNUNET_assert (NULL != my_identity);

  /* Use our peer identity's private key directly (for signing sig_R and
     sig_I) instead of round-tripping through the PILS service.  The
     signature is needed in the middle of processing a handshake message,
     and an asynchronous answer meant that every InitiatorHello and
     ResponderHello had to be parked with its kx across a callback: the kx
     could be torn down or freed underneath it, two hellos could be in
     flight at once, and if the answer never came (PILS restarting) the
     handshake stalled *and* the message was never acknowledged to
     TRANSPORT. */
  if (GNUNET_OK !=
      GNUNET_PILS_enable_private_key (GSC_pils))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                _ ("Failed to load our private key, "
                   "cannot run key exchange\n"));
    GSC_KX_done ();
    return;
  }

  nc = GNUNET_notification_context_create (1);
  transport =
    GNUNET_TRANSPORT_core_connect (GSC_cfg,
                                   my_identity,
                                   handlers,
                                   NULL, // cls - this connection-independant
                                         // cls seems not to be needed.
                                         // the connection-specific cls
                                         // will be set as a return value
                                         // of
                                         // handle_transport_notify_connect
                                   &handle_transport_notify_connect,
                                   &handle_transport_notify_disconnect);
  if (NULL == transport)
  {
    GSC_KX_done ();
    return;
  }

  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "Connected to TRANSPORT\n");

  GSC_complete_initialization_cb ();
}


void
pid_change_cb (void *cls,
               const struct GNUNET_HELLO_Parser *parser,
               const struct GNUNET_HashCode *hash)
{
  if (NULL != transport)
    return;

  GSC_KX_start ();
}


/**
 * Initialize KX subsystem.
 *
 * @return #GNUNET_OK on success, #GNUNET_SYSERR on failure
 */
int
GSC_KX_init (void)
{
  GSC_pils = GNUNET_PILS_connect (GSC_cfg,
                                  &pid_change_cb,
                                  NULL);
  if (NULL == GSC_pils)
  {
    GSC_KX_done ();
    return GNUNET_SYSERR;
  }

  return GNUNET_OK;
}


/**
 * Shutdown KX subsystem.
 */
void
GSC_KX_done ()
{
  if (NULL != GSC_pils)
  {
    GNUNET_PILS_disconnect (GSC_pils);
    GSC_pils = NULL;
  }
  if (NULL != transport)
  {
    GNUNET_TRANSPORT_core_disconnect (transport);
    transport = NULL;
  }
  if (NULL != rekey_task)
  {
    GNUNET_SCHEDULER_cancel (rekey_task);
    rekey_task = NULL;
  }
  if (NULL != nc)
  {
    GNUNET_notification_context_destroy (nc);
    nc = NULL;
  }
}


/**
 * Check how many messages are queued for the given neighbour.
 *
 * @param kxinfo data about neighbour to check
 * @return number of items in the message queue
 */
unsigned int
GSC_NEIGHBOURS_get_queue_length (const struct GSC_KeyExchangeInfo *kxinfo)
{
  return GNUNET_MQ_get_length (kxinfo->mq);
}


int
GSC_NEIGHBOURS_check_excess_bandwidth (const struct GSC_KeyExchangeInfo *kxinfo)
{
  return kxinfo->has_excess_bandwidth;
}


/**
 * Handle #GNUNET_MESSAGE_TYPE_CORE_MONITOR_PEERS request.  For this
 * request type, the client does not have to have transmitted an INIT
 * request.  All current peers are returned, regardless of which
 * message types they accept.
 *
 * @param mq message queue to add for monitoring
 */
void
GSC_KX_handle_client_monitor_peers (struct GNUNET_MQ_Handle *mq)
{
  struct GNUNET_MQ_Envelope *env;
  struct MonitorNotifyMessage *done_msg;
  struct GSC_KeyExchangeInfo *kx;

  GNUNET_notification_context_add (nc, mq);
  for (kx = kx_head; NULL != kx; kx = kx->next)
  {
    struct GNUNET_MQ_Envelope *env_notify;
    struct MonitorNotifyMessage *msg;

    env_notify = GNUNET_MQ_msg (msg, GNUNET_MESSAGE_TYPE_CORE_MONITOR_NOTIFY);
    msg->state = htonl ((uint32_t) kx->status);
    msg->peer = kx->peer;
    msg->timeout = GNUNET_TIME_absolute_hton (kx->timeout);
    GNUNET_MQ_send (mq, env_notify);
  }
  env = GNUNET_MQ_msg (done_msg, GNUNET_MESSAGE_TYPE_CORE_MONITOR_NOTIFY);
  done_msg->state = htonl ((uint32_t) GNUNET_CORE_KX_ITERATION_FINISHED);
  done_msg->timeout = GNUNET_TIME_absolute_hton (GNUNET_TIME_UNIT_FOREVER_ABS);
  GNUNET_MQ_send (mq, env);
}


/* end of gnunet-service-core_kx.c */
