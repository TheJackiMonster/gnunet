/*
     This file is part of GNUnet.
     Copyright (C) 2009, 2010, 2011 GNUnet e.V.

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
 * @file core/gnunet-service-core_kx.h
 * @brief code for managing the key exchange (SET_KEY, PING, PONG) with other peers
 * @author Christian Grothoff
 */
#ifndef GNUNET_SERVICE_CORE_KX_H
#define GNUNET_SERVICE_CORE_KX_H

#include "gnunet_util_lib.h"
#include "gnunet_core_service.h"

/**
 * Information about the status of a key exchange with another peer.
 */
struct GSC_KeyExchangeInfo;

/**
 * InitiatorHello (flight 1, plaintext).
 *
 * The initiator's ephemeral X25519 public key, a nonce, and the hash of the
 * responder's peer identity (so the responder can cheaply reject a hello not
 * meant for it).  Flight 1 is not encrypted: with a signed ephemeral key
 * exchange there is no static secret to protect it with, and the fields it
 * carries are not secret (the peer identity is known to the transport).
 * The initiator is authenticated by sig_I in the InitiatorDone, which covers
 * the transcript up to and including the ResponderHello.
 */
GNUNET_NETWORK_STRUCT_BEGIN
struct InitiatorHello
{
  /**
   * Message type is #GNUNET_MESSAGE_TYPE_CORE_INITIATOR_HELLO.
   */
  struct GNUNET_MessageHeader header;

  /**
   * Reserved, MUST be zero when sent and is ignored on receipt (it is
   * covered by the transcript).  Keeps @e r_I 8-byte aligned.
   */
  uint32_t reserved GNUNET_PACKED;

  /**
   * Random number to make replay attacks harder.
   */
  uint64_t r_I GNUNET_PACKED;

  /**
   * Ephemeral X25519 public key of the initiator.
   */
  struct GNUNET_CRYPTO_EcdhePublicKey pk_e;

  /**
   * Hash of the responder peer identity, H(pk_R).
   */
  struct GNUNET_HashCode h_pk_R;
};
GNUNET_NETWORK_STRUCT_END


/**
 * The ACK.  A record-layer message: it only ever appears inside an
 * EncryptedMessage.  It acknowledges the InitiatorDone (the responder's
 * first record under RATS_0) or answers a Heartbeat.
 */
struct ConfirmationAck
{
  /**
   * Message type is #GNUNET_MESSAGE_TYPE_CORE_ACK.
   */
  struct GNUNET_MessageHeader header;
};


/**
 * Plaintext of the encrypted part of the ResponderHello.  Encrypted with
 * RHTS, sequence number 0.
 */
GNUNET_NETWORK_STRUCT_BEGIN
struct ResponderHelloPayload
{
  /**
   * The peer class of the sending (responder) peer.
   */
  uint16_t peer_class GNUNET_PACKED;

  /* Followed by svcinfo_R (may be absent) */
};


/**
 * ResponderHello (flight 2).
 *
 * Carries the responder's ephemeral X25519 public key and sig_R, an Ed25519
 * signature by the responder over Transcript-Hash(T(pk_e)) of this exchange.
 * The encrypted payload (pc_R, svcinfo_R) and finished_R follow, each
 * encrypted individually with RHTS (sequence numbers 0 and 1).
 */
struct ResponderHello
{
  /**
   * Message type is #GNUNET_MESSAGE_TYPE_CORE_RESPONDER_HELLO.
   */
  struct GNUNET_MessageHeader header;

  /**
   * Reserved, as in #InitiatorHello.
   */
  uint32_t reserved GNUNET_PACKED;

  /**
   * Random number to make replay attacks harder.
   */
  uint64_t r_R GNUNET_PACKED;

  /**
   * Ephemeral X25519 public key of the responder.
   */
  struct GNUNET_CRYPTO_EcdhePublicKey pk_e;

  /**
   * Responder signature over Transcript-Hash(T(pk_e)) of this exchange.
   * Authenticates the responder's ephemeral key with its long-term Ed25519
   * identity key (the analogue of the server CertificateVerify of TLS 1.3).
   */
  struct GNUNET_CRYPTO_EddsaSignature sig_R;

  /* Followed by {ResponderHelloPayload}RHTS (seq 0) and
   * {finished_R}RHTS (seq 1), each with its own AEAD tag. */
};
GNUNET_NETWORK_STRUCT_END


/**
 * InitiatorDone (flight 3).
 *
 * Carries sig_I, an Ed25519 signature by the initiator over
 * Transcript-Hash(T(finished_R)) (the whole ResponderHello), and finished_I
 * encrypted with IHTS (sequence number 0).  The responder answers with an
 * ACK record under RATS_0.
 */
  GNUNET_NETWORK_STRUCT_BEGIN
struct InitiatorDone
{
  /**
   * Message type is #GNUNET_MESSAGE_TYPE_CORE_INITIATOR_DONE.
   */
  struct GNUNET_MessageHeader header;

  /**
   * Reserved, as in #InitiatorHello.
   */
  uint32_t reserved GNUNET_PACKED;

  /**
   * Initiator signature over Transcript-Hash(T(finished_R)) of this exchange.
   * Authenticates the initiator with its long-term Ed25519 identity key (the
   * analogue of the client CertificateVerify of TLS 1.3).
   */
  struct GNUNET_CRYPTO_EddsaSignature sig_I;

  /**
   * finished_I, encrypted with IHTS (sequence number 0).
   */
  struct GNUNET_HashCode finished;

  /**
   * AEAD tag for @e finished.
   */
  unsigned char tag[crypto_aead_xchacha20poly1305_ietf_ABYTES];
};
GNUNET_NETWORK_STRUCT_END

/**
 * EncryptedMessage
 *   - Epoch
 *   - Sequence Number
 *   - Timestamp
 *   - Tag
 */
struct EncryptedMessage
{
  /**
   * Message type is #GNUNET_MESSAGE_TYPE_CORE_PONG.
   */
  struct GNUNET_MessageHeader header;

  /** Epoch */
  uint64_t epoch GNUNET_PACKED;

  /**
   * Sequence number, in network byte order.  This field
   * must be the first encrypted/decrypted field
   * TODO how to define this properly and nicely?
   */
  uint64_t sequence_number GNUNET_PACKED;

  /**
   * The Poly1305 tag of the encrypted message
   * (which is starting at @e sequence_number),
   * used to verify message integrity. Everything after this value
   * (excluding this value itself) will be encrypted and
   * authenticated.  #ENCRYPTED_HEADER_SIZE must be set to the offset
   * of the *next* field.
   */
  unsigned char tag[crypto_aead_xchacha20poly1305_ietf_ABYTES];
};

/**
 * Heartbeat flags
 */
enum HeartbeatFlags
{
  /**
   * A key update is requested
   */
  GSC_HEARTBEAT_KEY_UPDATE_REQUESTED = 1,

};

/**
 * KeyUpdate
 *   - UpdateRequested
 *   - ServicesInfo
 *   - <key>
 */
struct Heartbeat
{
  /**
   * Message type is #GNUNET_MESSAGE_TYPE_CORE_PONG.
   */
  struct GNUNET_MessageHeader header;

  /**
   * Flags
   */
  uint32_t flags;

  /** TODO UpdateRequested */
  /** TODO ServicesInfo */
  /** TODO Key */
};


/**
 * Encrypt and transmit a message with the given payload.
 *
 * @param kx key exchange context
 * @param payload payload of the message
 * @param payload_size number of bytes in 'payload'
 */
void
GSC_KX_encrypt_and_transmit (struct GSC_KeyExchangeInfo *kx,
                             const void *payload,
                             size_t payload_size);


/**
 * Initialize KX subsystem.
 *
 * @return #GNUNET_OK on success, #GNUNET_SYSERR on failure
 */
int
GSC_KX_init (void);


/**
 * Shutdown KX subsystem.
 */
void
GSC_KX_done (void);


/**
 * Check if the given neighbour has excess bandwidth available.
 *
 * @param target neighbour to check
 * @return #GNUNET_YES if excess bandwidth is available, #GNUNET_NO if not
 */
int
GSC_NEIGHBOURS_check_excess_bandwidth (const struct
                                       GSC_KeyExchangeInfo *target);


/**
 * Check how many messages are queued for the given neighbour.
 *
 * @param target neighbour to check
 * @return number of items in the message queue
 */
unsigned int
GSC_NEIGHBOURS_get_queue_length (const struct GSC_KeyExchangeInfo *target);


/**
 * Handle #GNUNET_MESSAGE_TYPE_CORE_MONITOR_PEERS request.  For this
 * request type, the client does not have to have transmitted an INIT
 * request.  All current peers are returned, regardless of which
 * message types they accept.
 *
 * @param mq message queue to add for monitoring
 */
void
GSC_KX_handle_client_monitor_peers (struct GNUNET_MQ_Handle *mq);


#endif
/* end of gnunet-service-core_kx.h */
