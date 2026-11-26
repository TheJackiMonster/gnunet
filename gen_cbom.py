#!/usr/bin/env python3
"""Generate a CycloneDX 1.6 CBOM for the GNUnet source tree.

Usage: gen_cbom.py <gnunet-checkout> <output.json>

Every evidence occurrence is given as (file, regex); the line number is looked
up in the checkout at generation time, and a missing match is a hard error, so
the evidence cannot silently go stale.
"""
import datetime
import json
import re
import subprocess
import sys
import uuid

ROOT = sys.argv[1]
OUT = sys.argv[2]


def sh(*cmd):
    return subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True,
                          text=True).stdout.strip()


def line_of(path, pattern):
    rx = re.compile(pattern)
    with open(f"{ROOT}/{path}", encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            if rx.search(line):
                return n
    raise SystemExit(f"evidence not found: {path}: /{pattern}/")


def occ(path, pattern, ctx=None):
    o = {"location": path, "line": line_of(path, pattern)}
    if ctx:
        o["additionalContext"] = ctx
    return o


def props(**kv):
    return [{"name": f"gnunet:{k.replace('_', '-')}", "value": v}
            for k, v in kv.items() if v is not None]


COMPONENTS = []
PROVIDES = {}          # library/app bom-ref -> [crypto bom-refs]


def provide(by, ref):
    PROVIDES.setdefault(by, []).append(ref)


def alg(ref, name, primitive, *, desc, ev, by, oid=None, mode=None,
        padding=None, curve=None, param=None, funcs=(), classical=None,
        nistq=None, used_by=None, notes=None):
    ap = {"primitive": primitive,
          "executionEnvironment": "software-plain-ram",
          "implementationPlatform": "generic",
          "certificationLevel": ["none"]}
    if param:
        ap["parameterSetIdentifier"] = param
    if curve:
        ap["curve"] = curve
    if mode:
        ap["mode"] = mode
    if padding:
        ap["padding"] = padding
    if funcs:
        ap["cryptoFunctions"] = list(funcs)
    if classical is not None:
        ap["classicalSecurityLevel"] = classical
    if nistq is not None:
        ap["nistQuantumSecurityLevel"] = nistq
    cp = {"assetType": "algorithm", "algorithmProperties": ap}
    if oid:
        cp["oid"] = oid
    c = {"type": "cryptographic-asset", "bom-ref": f"crypto/algorithm/{ref}",
         "name": name, "description": desc, "cryptoProperties": cp,
         "evidence": {"occurrences": ev},
         "properties": props(used_by=used_by, notes=notes,
                             implemented_by=", ".join(by))}
    COMPONENTS.append(c)
    for b in by:
        provide(LIBREF[b], c["bom-ref"])
    return c["bom-ref"]


def proto(ref, name, ptype, *, desc, ev, refs, version=None, suites=None,
          notes=None, used_by=None):
    pp = {"type": ptype, "cryptoRefArray": [f"crypto/algorithm/{r}"
                                            for r in refs]}
    if version:
        pp["version"] = version
    if suites:
        pp["cipherSuites"] = suites
    c = {"type": "cryptographic-asset", "bom-ref": f"crypto/protocol/{ref}",
         "name": name, "description": desc,
         "cryptoProperties": {"assetType": "protocol",
                              "protocolProperties": pp},
         "evidence": {"occurrences": ev},
         "properties": props(used_by=used_by, notes=notes)}
    COMPONENTS.append(c)
    provide(APP, c["bom-ref"])


def material(ref, name, mtype, *, desc, ev, alg_ref=None, size=None,
             fmt=None, secured_by=None, notes=None):
    rp = {"type": mtype}
    if alg_ref:
        rp["algorithmRef"] = f"crypto/algorithm/{alg_ref}"
    if size:
        rp["size"] = size
    if fmt:
        rp["format"] = fmt
    if secured_by:
        rp["securedBy"] = {"mechanism": secured_by}
    c = {"type": "cryptographic-asset", "bom-ref": f"crypto/material/{ref}",
         "name": name, "description": desc,
         "cryptoProperties": {"assetType": "related-crypto-material",
                              "relatedCryptoMaterialProperties": rp},
         "evidence": {"occurrences": ev},
         "properties": props(notes=notes)}
    COMPONENTS.append(c)
    provide(APP, c["bom-ref"])


def cert(ref, name, *, desc, ev, subject, issuer, sig_ref, key_ref,
         ext="pem", notes=None):
    c = {"type": "cryptographic-asset", "bom-ref": f"crypto/certificate/{ref}",
         "name": name, "description": desc,
         "cryptoProperties": {
             "assetType": "certificate",
             "certificateProperties": {
                 "subjectName": subject, "issuerName": issuer,
                 "signatureAlgorithmRef": f"crypto/algorithm/{sig_ref}",
                 "subjectPublicKeyRef": f"crypto/material/{key_ref}",
                 "certificateFormat": "X.509",
                 "certificateExtension": ext}},
         "evidence": {"occurrences": ev},
         "properties": props(notes=notes)}
    COMPONENTS.append(c)
    provide(APP, c["bom-ref"])


# ---------------------------------------------------------------- libraries

version = sh("sh", "scripts/get_version.sh")
commit = sh("git", "rev-parse", "HEAD")
APP = "pkg:generic/gnunet@" + version

LIBS = [
    # key, name, host version, constraint, scope, purpose
    ("libsodium", "libsodium", "1.0.18", ">= 1.0.18", "required",
     "Primary crypto provider of libgnunetutil: Ed25519, X25519, SHA-2, "
     "HMAC, (X)ChaCha20-Poly1305, XSalsa20-Poly1305, Argon2id, Ed25519 "
     "group arithmetic, CSPRNG."),
    ("libgcrypt", "libgcrypt", "1.12.4", ">= 1.6.0", "required",
     "ECDSA, RSA (blind signatures), AES/Twofish, SHA-512 file hashing, "
     "MPI arithmetic for Paillier/ElGamal, RNG."),
    ("gnutls", "GnuTLS", "3.8.9", "any (optional)", "optional",
     "TLS 1.3 for the HTTP/3 communicator (via ngtcp2), X.509 minting and "
     "DANE in gnunet-gns-proxy, TLS backend of libmicrohttpd."),
    ("ngtcp2", "ngtcp2 + ngtcp2_crypto_gnutls", "1.11.0", "any (optional)",
     "optional", "QUIC transport for gnunet-communicator-http3."),
    ("nghttp3", "nghttp3", "1.8.0", "any (optional)", "optional",
     "HTTP/3 framing for gnunet-communicator-http3 (no crypto of its own)."),
    ("quiche", "quiche", None, "any (optional, -Dexperimental)", "optional",
     "QUIC + TLS 1.3 (BoringSSL) for the experimental QUIC communicator; "
     "not present on the analysis host."),
    ("libjose", "libjose", None, "any (optional)", "optional",
     "JWS RS256 signing and RSA JWK generation for the reclaim OpenID "
     "Connect REST plugin; not present on the analysis host."),
    ("libcurl", "libcurl", "8.14.1", ">= 7.85.0", "required",
     "HTTPS client (gnunet-gns-proxy upstream, hostlist)."),
    ("libmicrohttpd", "GNU libmicrohttpd", "1.0.9", "any", "required",
     "HTTP(S) server; HTTPS in gnunet-gns-proxy uses its GnuTLS backend."),
    ("openssl-cli", "OpenSSL command-line tool", "3.5.7",
     "runtime tool, optional", "optional",
     "Fallback certificate generator in gnunet-gns-proxy-setup-ca and "
     "gnunet-transport-certificate-creation when GnuTLS certtool is absent."),
    ("certtool", "GnuTLS certtool", "3.8.9", "runtime tool, optional",
     "optional",
     "Preferred certificate generator in the two certificate scripts."),
]
LIBREF = {"gnunet": APP}
lib_components = []
for key, name, ver, constraint, scope, purpose in LIBS:
    ref = f"pkg:generic/{key}" + (f"@{ver}" if ver else "")
    LIBREF[key] = ref
    c = {"type": "application" if key in ("openssl-cli", "certtool")
         else "library",
         "bom-ref": ref, "name": name, "scope": scope,
         "description": purpose,
         "properties": props(required_version=constraint)}
    if ver:
        c["version"] = ver
        c["properties"] += props(version_source="detected on the analysis "
                                 "host (Debian 13); GNUnet does not pin it")
    else:
        c["properties"] += props(version_source="not installed on the "
                                 "analysis host")
    lib_components.append(c)

U = "src/lib/util/"
HDR = "src/include/gnunet_crypto_lib.h"
KX = "src/service/core/gnunet-service-core_kx.c"
TCP = "src/service/transport/gnunet-communicator-tcp.c"
UDP = "src/service/transport/gnunet-communicator-udp.c"
P2P = "src/service/transport/gnunet-communicator-libp2p.c"
H3 = "src/service/transport/gnunet-communicator-http3.c"
QUIC = "src/service/transport/gnunet-communicator-quic.c"
TSVC = "src/service/transport/gnunet-service-transport.c"
CADET = "src/service/cadet/gnunet-service-cadet_tunnels.c"
GNSC = "src/lib/gnsrecord/gnsrecord_crypto.c"
PROXY = "src/service/gns/gnunet-gns-proxy.c"
SETUPCA = "src/cli/gns/gnunet-gns-proxy-setup-ca.in"
TCERT = "src/service/transport/gnunet-transport-certificate-creation.in"
OIDC = "src/service/rest/oidc_helper.c"
OIDCP = "src/service/rest/openid_plugin.c"
MSG = "src/service/messenger/messenger_api_message.c"
SS = "src/contrib/service/secretsharing/gnunet-service-secretsharing.c"

# ---------------------------------------------------------------- algorithms

alg("ed25519", "Ed25519", "signature", oid="1.3.101.112", curve="Ed25519",
    funcs=("keygen", "sign", "verify"), classical=128, nistq=0,
    by=["libsodium"],
    desc="EdDSA (RFC 8032, pure Ed25519) over a GNUNET_CRYPTO_"
    "SignaturePurpose header. Peer identities, HELLOs, DHT path "
    "signatures, transport/communicator handshakes, NSE flood messages, "
    "EDKEY GNS zones, messenger, file-sharing.",
    used_by="util, pils, hello, dht, transport, core, nse, fs, gns, "
    "identity, messenger, revocation, cadet, rps, conversation",
    ev=[occ(U + "crypto_ecc.c", r"crypto_sign_detached \("),
        occ(U + "crypto_ecc.c", r"crypto_sign_verify_detached \("),
        occ("src/lib/hello/hello-uri.c",
            r"GNUNET_CRYPTO_eddsa_verify \(GNUNET_SIGNATURE_PURPOSE_HELLO"),
        occ("src/service/dht/dht_helper.c", r"GNUNET_CRYPTO_eddsa_sign \("),
        occ(TCP, r"GNUNET_CRYPTO_eddsa_sign \(")])

alg("ecdsa-ed25519-sha512", "ECDSA (curve Ed25519, SHA-512, RFC 6979)",
    "signature", curve="Ed25519", funcs=("keygen", "sign", "verify"),
    classical=128, nistq=0, by=["libgcrypt", "libsodium"],
    desc="ECDSA computed by libgcrypt on the Ed25519 curve with "
    "deterministic nonces (RFC 6979) over a SHA-512 digest; public keys via "
    "libsodium. Used for PKEY GNS zones (RFC 9498) and ego keys.",
    used_by="gnsrecord, namestore, identity, reclaim, rest",
    notes="Non-standard curve for ECDSA; no registered OID.",
    ev=[occ(U + "crypto_ecc.c", r"flags rfc6979"),
        occ(U + "crypto_ecc.c", r"sig-val\(ecdsa"),
        occ(GNSC, r"GNUNET_CRYPTO_ecdsa_sign_derived \(")])

alg("rfc9498-key-blinding", "Zone-key blinding (RFC 9498, Ed25519 group)",
    "other", curve="Ed25519", funcs=("keyderive", "sign", "verify"),
    classical=128, nistq=0, by=["gnunet", "libsodium"],
    desc="Derives blinded public/private keys d' = h*d mod L, h from the "
    "GNUnet HKDF over (pub, label, context), for both PKEY (ECDSA) and "
    "EDKEY (EdDSA) zones; GNS records are signed and queried under the "
    "blinded key. Also used for FS UBlocks.",
    used_by="gnsrecord, gns, namestore, fs, revocation",
    ev=[occ(U + "crypto_ecc_gnsrecord.c", r"salt = \"key-derivation\""),
        occ(U + "crypto_ecc_gnsrecord.c",
            r"^GNUNET_CRYPTO_eddsa_public_key_derive \("),
        occ(U + "crypto_ecc_gnsrecord.c",
            r"^GNUNET_CRYPTO_ecdsa_public_key_derive \(")])

alg("edx25519", "EdX25519 (iteratively derivable Ed25519)", "signature",
    curve="Ed25519", funcs=("keygen", "keyderive", "sign", "verify"),
    classical=128, nistq=0, by=["gnunet", "libsodium"],
    desc="Ed25519 variant allowing repeated key derivation; exported by "
    "libgnunetutil for GNU Taler (age restriction). In-tree only the test "
    "vector generator calls it.",
    used_by="util (exported API), cli/util gnunet-crypto-tvg",
    ev=[occ(U + "crypto_edx25519.c", r"edx25519-derivation"),
        occ("src/cli/util/gnunet-crypto-tvg.c", r"GNUNET_CRYPTO_edx25519_")])

alg("rsa-fdh-blind", "RSA-FDH blind signature (Chaum)", "signature",
    padding="other", funcs=("keygen", "sign", "verify", "other"),
    param="modulus size chosen by caller (2048 in test vectors)",
    classical=112, nistq=0, by=["libgcrypt", "gnunet"],
    desc="Raw RSA (flags raw) with a full-domain hash and blinding factor "
    "both derived by HKDF + rejection sampling into Z_n "
    "(GNUNET_CRYPTO_kdf_mod_mpi). Exported for GNU Taler; in-tree used by "
    "the pq/sq/json serialization helpers and test vectors.",
    used_by="util, lib/pq, lib/sq, lib/json (exported API)",
    notes="Security level shown is for a 2048-bit modulus.",
    ev=[occ(U + "crypto_rsa.c", r"RSA-FDA FTpsW!"),
        occ(U + "crypto_rsa.c", r"Blinding KDF\""),
        occ(U + "crypto_rsa.c", r"\(data \(flags raw\)"),
        occ("src/cli/util/gnunet-crypto-tvg.c",
            r"rsa_private_key_create \(2048\)")])

alg("cs-blind-schnorr", "Clause Blind Schnorr signature (Ed25519 group)",
    "signature", curve="Ed25519", funcs=("keygen", "sign", "verify",
                                         "other"),
    classical=128, nistq=0, by=["gnunet", "libsodium"],
    desc="Clause blind Schnorr signatures; nonces and blinding secrets via "
    "the GNUnet HKDF, hash-to-curve labelled \"Curve25519FDH\". Exported "
    "for GNU Taler.",
    used_by="util, lib/pq, lib/json (exported API)",
    ev=[occ(U + "crypto_cs.c", r"Curve25519FDH"),
        occ(U + "crypto_cs.c", r"\"alphabeta\"")])

alg("x25519", "X25519", "key-agree", oid="1.3.101.110", curve="Curve25519",
    funcs=("keygen", "other"), classical=128, nistq=0, by=["libsodium"],
    desc="ECDH on Curve25519 (crypto_scalarmult). The legacy ECDH helpers "
    "hash the shared point with SHA-512; Ed25519 keys are mapped to X25519 "
    "for ECDH and KEMs.",
    used_by="util, cadet, core, transport, messenger",
    ev=[occ(U + "crypto_ecc.c", r"crypto_scalarmult \(p, priv->d, pub->q_y\)"),
        occ(U + "crypto_ecc.c", r"crypto_scalarmult_curve25519 \("),
        occ(CADET, r"GNUNET_CRYPTO_ecc_ecdh \(")])

alg("dhkem-x25519-hkdf-sha256", "DHKEM(X25519, HKDF-SHA256)", "kem",
    curve="Curve25519", param="HPKE KEM 0x0020",
    funcs=("keygen", "encapsulate", "decapsulate"), classical=128, nistq=0,
    by=["gnunet", "libsodium"],
    desc="RFC 9180 DHKEM. GNUNET_CRYPTO_eddsa_kem_encaps applies it to an "
    "EdDSA peer key converted to X25519.",
    used_by="core (CAKE handshake), transport (DV), messenger, identity CLI",
    ev=[occ(HDR, r"GNUNET_CRYPTO_HPKE_KEM_DH_X25519_HKDF256 = 0x0020"),
        occ(U + "crypto_hpke.c", r"^GNUNET_CRYPTO_eddsa_kem_encaps \("),
        occ(KX, r"GNUNET_CRYPTO_eddsa_kem_encaps \("),
        occ(TSVC, r"GNUNET_CRYPTO_eddsa_kem_encaps \(")])

alg("dhkem-x25519-elligator-hkdf-sha256",
    "DHKEM(X25519-Elligator2, HKDF-SHA256)", "kem", curve="Curve25519",
    param="HPKE KEM 0x0022 (private use)",
    funcs=("encapsulate", "decapsulate"), classical=128, nistq=0,
    by=["gnunet", "libsodium"],
    desc="RFC 9180-style DHKEM whose encapsulation is an Elligator 2 "
    "representative, so handshakes are indistinguishable from random.",
    used_by="transport communicators (tcp, udp, libp2p)",
    notes="KEM id 0x0022 is not IANA-registered.",
    ev=[occ(HDR, r"X25519ELLIGATOR_HKDF256 = 0x0022"),
        occ(TCP, r"GNUNET_CRYPTO_hpke_elligator_kem_encaps \("),
        occ(UDP, r"GNUNET_CRYPTO_hpke_elligator_kem_encaps \("),
        occ(P2P, r"GNUNET_CRYPTO_hpke_elligator_kem_encaps \(")])

alg("elligator2", "Elligator 2 (Curve25519)", "other", curve="Curve25519",
    funcs=("other",), by=["gnunet", "libsodium"],
    desc="Uniform encoding of Curve25519 points to byte strings and back.",
    used_by="util (Elligator KEM)",
    ev=[occ(U + "crypto_elligator.c",
            r"^GNUNET_CRYPTO_ecdhe_elligator_encoding \("),
        occ(U + "crypto_elligator.c",
            r"^GNUNET_CRYPTO_ecdhe_elligator_decoding \(")])

alg("hpke", "HPKE: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305",
    "pke", curve="Curve25519",
    param="RFC 9180 suite 0x0020/0x0001/0x0003; modes base, psk, auth, "
    "auth-psk", funcs=("encrypt", "decrypt", "encapsulate", "decapsulate"),
    classical=128, nistq=0, by=["gnunet", "libsodium"],
    desc="RFC 9180 Hybrid Public Key Encryption implemented in "
    "crypto_hpke.c; one-shot seal/open used to deliver messenger group keys "
    "and by gnunet-identity encrypt/decrypt.",
    used_by="messenger, identity CLI, core",
    ev=[occ(HDR, r"GNUNET_CRYPTO_HPKE_AEAD_ID 0x0003"),
        occ(U + "crypto_hpke.c", r"^GNUNET_CRYPTO_hpke_seal_oneshot \("),
        occ(MSG, r"GNUNET_CRYPTO_hpke_seal_oneshot \("),
        occ("src/cli/identity/gnunet-identity.c", r"GNUNET_CRYPTO_hpke_")])

alg("xchacha20-poly1305", "XChaCha20-Poly1305", "ae", param="256",
    funcs=("keygen", "encrypt", "decrypt", "tag"), classical=256, nistq=1,
    by=["libsodium"],
    desc="IETF XChaCha20-Poly1305 AEAD (24-byte nonce) behind "
    "GNUNET_CRYPTO_aead_*; record protection in core and CADET, transport DV "
    "boxes, file-sharing CHK blocks and UBlocks, messenger.",
    used_by="core, cadet, transport, fs, messenger",
    ev=[occ(U + "crypto_symmetric.c",
            r"crypto_aead_xchacha20poly1305_ietf_encrypt_detached"),
        occ(KX, r"crypto_aead_xchacha20poly1305_ietf_encrypt \("),
        occ(CADET, r"GNUNET_CRYPTO_aead_encrypt \("),
        occ("src/service/fs/fs_tree.c", r"GNUNET_CRYPTO_aead_encrypt \("),
        occ(TSVC, r"GNUNET_CRYPTO_aead_encrypt \(")])

alg("chacha20-poly1305", "ChaCha20-Poly1305", "ae",
    oid="1.2.840.113549.1.9.16.3.18", param="256",
    funcs=("encrypt", "decrypt", "tag"), classical=256, nistq=1,
    by=["libsodium", "gnutls"],
    desc="RFC 8439 AEAD; the HPKE AEAD (id 0x0003) and a TLS 1.3 cipher "
    "enabled for the HTTP/3 communicator.",
    used_by="util (HPKE), transport http3",
    ev=[occ(U + "crypto_hpke.c", r"crypto_aead_chacha20poly1305_ietf_encrypt"),
        occ(H3, r"\+CHACHA20-POLY1305")])

alg("chacha20", "ChaCha20 (IETF)", "stream-cipher", param="256",
    funcs=("encrypt", "decrypt"), classical=256, nistq=1, by=["libsodium"],
    desc="Record sequence-number encryption in the core key exchange, in "
    "the style of DTLS 1.3 (RFC 9147, Section 4.2.3).",
    used_by="core",
    ev=[occ(KX, r"crypto_stream_chacha20_ietf_xor_ic \(")])

alg("xsalsa20-poly1305", "XSalsa20-Poly1305 (secretbox)", "ae", param="256",
    funcs=("encrypt", "decrypt", "tag"), classical=256, nistq=1,
    by=["libsodium"],
    desc="NaCl secretbox; encrypts GNS record blocks of EDKEY zones "
    "(RFC 9498).", used_by="gnsrecord, gns, namestore, zonemaster",
    ev=[occ(U + "crypto_symmetric.c", r"crypto_secretbox_detached \("),
        occ(GNSC, r"gns-xsalsa-ctx-key")])

alg("aes-256-ctr", "AES-256-CTR", "block-cipher", mode="ctr", param="256",
    funcs=("encrypt", "decrypt"), classical=256, nistq=1, by=["libgcrypt"],
    desc="Encrypts GNS record blocks of PKEY zones (RFC 9498) and the byte "
    "stream of the TCP and libp2p communicators (authenticated separately "
    "with HMAC-SHA512).",
    used_by="gnsrecord, transport (tcp, libp2p)",
    ev=[occ(U + "crypto_symmetric.c", r"GCRY_CIPHER_MODE_CTR"),
        occ(GNSC, r"gns-aes-ctx-key"),
        occ(TCP, r"gcry_cipher_open \(cipher"),
        occ(P2P, r"gcry_cipher_open \(cipher")])

alg("aes-256-gcm", "AES-256-GCM", "ae", mode="gcm", param="256",
    oid="2.16.840.1.101.3.4.1.46", funcs=("encrypt", "decrypt", "tag"),
    classical=256, nistq=1, by=["libgcrypt", "gnutls"],
    desc="Per-packet AEAD of the UDP communicator (libgcrypt); also a TLS "
    "1.3 cipher enabled for the HTTP/3 communicator.",
    used_by="transport (udp, http3)",
    ev=[occ(UDP, r"GCRY_CIPHER_MODE_GCM"), occ(H3, r"\+AES-256-GCM")])

alg("aes-128-gcm", "AES-128-GCM", "ae", mode="gcm", param="128",
    oid="2.16.840.1.101.3.4.1.6", funcs=("encrypt", "decrypt", "tag"),
    classical=128, nistq=1, by=["gnutls"],
    desc="TLS 1.3 cipher enabled for the HTTP/3 communicator.",
    used_by="transport (http3)", ev=[occ(H3, r"\+AES-128-GCM")])

alg("aes-128-ccm", "AES-128-CCM", "ae", mode="ccm", param="128",
    oid="2.16.840.1.101.3.4.1.7", funcs=("encrypt", "decrypt", "tag"),
    classical=128, nistq=1, by=["gnutls"],
    desc="TLS 1.3 cipher enabled for the HTTP/3 communicator.",
    used_by="transport (http3)", ev=[occ(H3, r"\+AES-128-CCM")])

alg("aes-256-cfb", "AES-256-CFB", "block-cipher", mode="cfb", param="256",
    oid="2.16.840.1.101.3.4.1.44", funcs=("keygen", "encrypt", "decrypt"),
    classical=256, nistq=1, by=["libgcrypt"],
    desc="First layer of the legacy GNUNET_CRYPTO_symmetric_encrypt "
    "(AES-256-CFB then Twofish-256-CFB, unauthenticated).",
    used_by="none in-tree (deprecated public API of libgnunetutil)",
    notes="Unauthenticated; API marked deprecated in favour of AEAD/HPKE.",
    ev=[occ(U + "crypto_symmetric.c", r"GCRY_CIPHER_MODE_CFB"),
        occ(HDR, r"deprecated \(\"Use HPKE")])

alg("twofish-256-cfb", "Twofish-256-CFB", "block-cipher", mode="cfb",
    param="256", funcs=("keygen", "encrypt", "decrypt"), classical=256,
    nistq=1, by=["libgcrypt"],
    desc="Second layer of the legacy GNUNET_CRYPTO_symmetric_encrypt.",
    used_by="none in-tree (deprecated public API of libgnunetutil)",
    notes="Unauthenticated; API marked deprecated.",
    ev=[occ(U + "crypto_symmetric.c", r"GCRY_CIPHER_TWOFISH")])

alg("sha-512", "SHA-512", "hash", oid="2.16.840.1.101.3.4.2.3",
    param="512", funcs=("digest",), classical=256, nistq=2,
    by=["libsodium", "libgcrypt"],
    desc="GNUNET_HashCode: content addressing (DHT keys, FS CHK keys), "
    "handshake transcripts, ECDH output hashing, the ECDSA digest; file "
    "hashing via libgcrypt.", used_by="nearly every subsystem",
    ev=[occ(U + "crypto_hash.c", r"crypto_hash_sha512 \("),
        occ(U + "crypto_hash_file.c", r"GCRY_MD_SHA512"),
        occ("src/service/fs/fs_tree.c", r"GNUNET_CRYPTO_hash \(pt_block")])

alg("sha-384", "SHA-384", "hash", oid="2.16.840.1.101.3.4.2.2", param="384",
    funcs=("digest",), classical=192, nistq=2, by=["gnutls"],
    desc="Hash of the TLS_AES_256_GCM_SHA384 suite on the HTTP/3 "
    "communicator.", used_by="transport (http3)",
    ev=[occ(H3, r"\+AES-256-GCM")])

alg("sha-256", "SHA-256", "hash", oid="2.16.840.1.101.3.4.2.1", param="256",
    funcs=("digest",), classical=128, nistq=2,
    by=["libsodium", "libgcrypt"],
    desc="PKCE S256 code challenge in the OpenID Connect helper; hashing "
    "step of RFC 9498 key blinding; JWS RS256.",
    used_by="rest (OIDC), util (key blinding)",
    ev=[occ(OIDC, r"GCRY_MD_SHA256"),
        occ(U + "crypto_ecc_gnsrecord.c", r"crypto_hash_sha256_init")])

alg("hmac-sha512", "HMAC-SHA512", "mac", oid="1.2.840.113549.2.11",
    param="512", funcs=("tag", "verify"), classical=256, nistq=2,
    by=["libsodium"],
    desc="GNUNET_CRYPTO_hmac: TCP/libp2p communicator box MAC, Finished "
    "MAC of the core handshake, CADET Axolotl header MAC, messenger, and "
    "HS512 OIDC ID tokens. Also the extract step of the GNUnet HKDF.",
    used_by="transport, core, cadet, messenger, rest (OIDC), rps",
    ev=[occ(U + "crypto_hash.c", r"crypto_auth_hmacsha512_init"),
        occ(TCP, r"GNUNET_CRYPTO_hmac \(hmac_secret"),
        occ(KX, r"GNUNET_CRYPTO_hmac \(&fk_R"),
        occ(CADET, r"axolotl HMAC-HASH"),
        occ("src/service/rest/oidc_helper.h", r"JWT_ALG_VALUE_HMAC")])

alg("hmac-sha256", "HMAC-SHA256", "mac", oid="1.2.840.113549.2.9",
    param="256", funcs=("tag",), classical=128, nistq=2, by=["libsodium"],
    desc="PRF of HKDF-Expand (both HKDF variants) and of HKDF-SHA256 "
    "extract.", used_by="util (HKDF)",
    ev=[occ(U + "crypto_hkdf.c", r"crypto_auth_hmacsha256_init")])

alg("hkdf-sha256", "HKDF-SHA256", "kdf", oid="1.2.840.113549.1.9.16.3.28",
    funcs=("keyderive",), classical=128, nistq=2, by=["gnunet", "libsodium"],
    desc="RFC 5869 extract/expand (GNUNET_CRYPTO_hkdf_extract / _expand): "
    "TLS 1.3-style key schedule of the core handshake, UDP/TCP communicator "
    "keys, PILS ephemeral peer keys, HPKE labelled extract/expand.",
    used_by="core, transport, pils, util (HPKE)",
    ev=[occ(U + "crypto_hkdf.c", r"^GNUNET_CRYPTO_hkdf_extract \("),
        occ(KX, r"GNUNET_CRYPTO_hkdf_extract \(es"),
        occ(UDP, r"gnunet-communicator-udp-key"),
        occ("src/service/pils/pils_api.c", r"gnunet-pils-ephemeral-peer-key")])

alg("hkdf-gnunet", "GNUnet HKDF (HMAC-SHA512 extract, HMAC-SHA256 expand)",
    "kdf", funcs=("keyderive",), classical=128, nistq=2,
    by=["gnunet", "libsodium"],
    desc="GNUNET_CRYPTO_hkdf_gnunet: RFC 5869 structure with mixed hash "
    "functions. GNS record keys/IVs (RFC 9498), CADET Axolotl chain keys, "
    "messenger, FS UBlock keys, CS nonces, RSA FDH and blinding "
    "(GNUNET_CRYPTO_kdf_mod_mpi).",
    used_by="gnsrecord, cadet, messenger, fs, util (CS, RSA)",
    notes="Non-standard HKDF instantiation; no OID.",
    ev=[occ(U + "crypto_hkdf.c", r"^GNUNET_CRYPTO_hkdf_gnunet_v \("),
        occ(U + "crypto_kdf.c", r"^GNUNET_CRYPTO_kdf_mod_mpi \("),
        occ(GNSC, r"gns-aes-ctx-key"),
        occ(CADET, r"axolotl derive key")])

alg("argon2id", "Argon2id", "kdf",
    param="v1.3, t=3, m=1 MiB, p=1, 64-byte output",
    funcs=("digest",), by=["libsodium"],
    desc="Memory-hard hash for proof-of-work: NSE flood messages and GNS "
    "key revocation (RFC 9498, Section 6).",
    used_by="nse, revocation, gnsrecord",
    notes="Used as a PoW function, not for password storage.",
    ev=[occ(U + "crypto_pow.c", r"crypto_pwhash_argon2id \("),
        occ("src/service/nse/gnunet-service-nse.c",
            r"GNUNET_CRYPTO_pow_hash \("),
        occ("src/lib/gnsrecord/gnsrecord_pow.c",
            r"GNUNET_CRYPTO_pow_hash \(")])

alg("siphash-1-3", "SipHash-1-3", "mac", param="128-bit key, 64-bit output",
    funcs=("tag",), by=["gnunet"],
    desc="Keyed with a random per-map key to protect the in-memory multi "
    "hash maps against hash flooding (unless created unprotected).",
    used_by="util (container_multimap)",
    ev=[occ(U + "container_multimap.c", r"^siphash13 \(")])

alg("drbg-libsodium", "libsodium randombytes (OS CSPRNG)", "drbg",
    funcs=("generate",), by=["libsodium"],
    desc="GNUNET_CRYPTO_random_block / _u32 / _u64: all key, nonce and "
    "salt generation in libgnunetutil.", used_by="all subsystems",
    ev=[occ(U + "crypto_random.c", r"randombytes_buf \("),
        occ(U + "crypto_random.c", r"randombytes_uniform \(")])

alg("drbg-libgcrypt", "libgcrypt RNG", "drbg", funcs=("generate",),
    by=["libgcrypt"],
    desc="gcry_randomize / gcry_mpi_randomize: legacy session keys, "
    "Paillier key generation and encryption randomness, secret sharing.",
    used_by="util (symmetric, paillier), secretsharing",
    notes="contrib/secretsharing draws the secret polynomial coefficients "
    "and proof randomness at GCRY_WEAK_RANDOM, which libgcrypt documents "
    "for nonces, not for secret keys.",
    ev=[occ(U + "crypto_symmetric.c", r"GCRY_STRONG_RANDOM"),
        occ(U + "crypto_paillier.c", r"GCRY_STRONG_RANDOM"),
        occ(SS, r"GCRY_WEAK_RANDOM")])

alg("paillier-2048", "Paillier (2048-bit)", "pke",
    param="2048", funcs=("keygen", "encrypt", "decrypt", "other"),
    classical=112, nistq=0, by=["gnunet", "libgcrypt"],
    desc="Additively homomorphic encryption over libgcrypt MPIs; secure "
    "scalar product and secret-sharing share transfer (contrib).",
    used_by="contrib/scalarproduct, contrib/secretsharing",
    ev=[occ(HDR, r"GNUNET_CRYPTO_PAILLIER_BITS 2048"),
        occ(U + "crypto_paillier.c", r"gcry_prime_generate"),
        occ("src/contrib/service/scalarproduct/"
            "gnunet-service-scalarproduct_alice.c",
            r"GNUNET_CRYPTO_paillier_decrypt \(")])

alg("elgamal-1024", "ElGamal (1024-bit safe-prime group, threshold)", "pke",
    param="1024-bit p, fixed group parameters P/Q/G",
    funcs=("keygen", "encrypt", "decrypt"), classical=80, nistq=0,
    by=["gnunet", "libgcrypt"],
    desc="Threshold ElGamal of the contrib secretsharing service, over a "
    "hard-coded 1024-bit group.", used_by="contrib/secretsharing, consensus",
    notes="1024-bit discrete-log group: about 80-bit classical security, "
    "below current minimums (NIST SP 800-57: 2048).",
    ev=[occ("src/include/gnunet_secretsharing_service.h",
            r"GNUNET_SECRETSHARING_ELGAMAL_BITS 1024"),
        occ(SS, r"static gcry_mpi_t elgamal_q")])

alg("ecc-dlog-ed25519", "Small-value ECC discrete log (Ed25519 group)",
    "other", curve="Ed25519", funcs=("other",), by=["gnunet", "libsodium"],
    desc="Point arithmetic plus baby-step/giant-step dlog for small values; "
    "ECC variant of the secure scalar product.",
    used_by="contrib/scalarproduct",
    ev=[occ(U + "crypto_ecc_dlog.c", r"^GNUNET_CRYPTO_ecc_dlog \("),
        occ("src/contrib/service/scalarproduct/"
            "gnunet-service-scalarproduct-ecc_alice.c",
            r"GNUNET_CRYPTO_ecc_pmul_mpi \(")])

# RSA in X.509 / TLS / JOSE
alg("rsa-1024", "RSA-1024", "signature", oid="1.2.840.113549.1.1.1",
    param="1024", funcs=("keygen", "sign"), classical=80, nistq=0,
    by=["openssl-cli"],
    desc="Key size of the OpenSSL fallback path in both certificate "
    "scripts: `openssl genrsa 1024` for the transport HTTPS/HTTP3 "
    "certificate, and openssl.cnf default_bits = 1024 for the GNS proxy "
    "CA, whose key also signs every per-name certificate.",
    used_by="transport (http3) certificate, gns-proxy CA",
    notes="Below every current minimum; OpenSSL 3 at security level 2 "
    "refuses such keys in TLS.",
    ev=[occ(TCERT, r"openssl genrsa -out \$KEYFILE 1024"),
        occ("src/cli/gns/openssl.cnf", r"^default_bits"),
        occ(SETUPCA, r"openssl req -config")])

alg("rsa-2048", "RSA-2048", "signature", oid="1.2.840.113549.1.1.1",
    param="2048", funcs=("keygen", "sign", "verify"), classical=112,
    nistq=0, by=["libjose"],
    desc="RSA JWK generated by the reclaim OpenID Connect plugin to sign "
    "RS256 ID tokens.", used_by="rest (OpenID Connect)",
    ev=[occ(OIDCP, r"\"kty\", \"RSA\", \"bits\", 2048")])

alg("rsa-3072", "RSA-3072", "signature", oid="1.2.840.113549.1.1.1",
    param="3072", funcs=("keygen", "sign"), classical=128, nistq=0,
    by=["certtool"],
    desc="Default key of `certtool --generate-privkey` (GnuTLS 3.8, "
    "security level High), the preferred path of both certificate scripts.",
    used_by="transport (http3) certificate, gns-proxy CA",
    ev=[occ(TCERT, r"\$CERTTOOL --generate-privkey"),
        occ(SETUPCA, r"\$CERTTOOL --generate-privkey")])

alg("rsassa-pkcs1v15-sha256", "RSASSA-PKCS1-v1_5 with SHA-256 "
    "(sha256WithRSAEncryption / JWS RS256)", "signature",
    oid="1.2.840.113549.1.1.11", padding="pkcs1v15",
    funcs=("sign", "verify"), by=["libjose", "openssl-cli", "certtool"],
    desc="Self-signature of certificates made by the setup scripts (tool "
    "default digest) and the RS256 JWS on OIDC ID tokens.",
    used_by="rest (OIDC), certificate scripts",
    ev=[occ("src/service/rest/oidc_helper.h", r"JWT_ALG_VALUE_RSA"),
        occ(OIDC, r"jose_jws_sig \(")])

alg("rsassa-pkcs1v15-sha512", "RSASSA-PKCS1-v1_5 with SHA-512 "
    "(sha512WithRSAEncryption)", "signature", oid="1.2.840.113549.1.1.13",
    padding="pkcs1v15", funcs=("sign",), by=["gnutls"],
    desc="gnunet-gns-proxy signs each per-name certificate with the proxy "
    "CA key and SHA-512.", used_by="gns (gnunet-gns-proxy)",
    ev=[occ(PROXY, r"GNUTLS_DIG_SHA512")])

alg("rsassa-pss", "RSASSA-PSS (TLS 1.3 CertificateVerify)", "signature",
    oid="1.2.840.113549.1.1.10", funcs=("sign", "verify"), by=["gnutls"],
    desc="TLS 1.3 mandates RSA-PSS for handshake signatures with RSA "
    "certificates, which is what the HTTP/3 communicator's certificate "
    "carries.", used_by="transport (http3)",
    ev=[occ(H3, r"gnutls_certificate_set_x509_key_file \(")])

for grp, oid, lvl, sec in (("P-256", "1.2.840.10045.3.1.7", 128, "SECP256R1"),
                           ("P-384", "1.3.132.0.34", 192, "SECP384R1"),
                           ("P-521", "1.3.132.0.35", 256, "SECP521R1")):
    alg("ecdh-" + grp.lower(), f"ECDH {grp}", "key-agree", oid=oid,
        curve=grp, funcs=("keygen", "other"), classical=lvl, nistq=0,
        by=["gnutls"],
        desc=f"TLS 1.3 key-exchange group {sec} enabled for the HTTP/3 "
        "communicator (alongside X25519).", used_by="transport (http3)",
        ev=[occ(H3, r"\+GROUP-" + sec)])

# ---------------------------------------------------------------- protocols

proto("core-cake", "GNUnet core key exchange (CAKE, \"cake10\")", "other",
      version="cake10",
      desc="Authenticated KEM-based handshake between peers modelled on the "
      "TLS 1.3 key schedule, with DTLS 1.3 (RFC 9147) retransmission and "
      "anti-replay windows. Ephemeral DHKEM(X25519) plus a KEM to each "
      "peer's static EdDSA key; HKDF-SHA256 key schedule over a SHA-512 "
      "transcript; HMAC-SHA512 Finished messages; XChaCha20-Poly1305 "
      "records with ChaCha20-encrypted sequence numbers; key updates.",
      used_by="core",
      refs=["dhkem-x25519-hkdf-sha256", "x25519", "ed25519", "hkdf-sha256",
            "hmac-sha512", "sha-512", "xchacha20-poly1305", "chacha20"],
      ev=[occ(KX, r"define CAKE_LABEL"), occ(KX, r"I_HS_TRAFFIC_STR"),
          occ(KX, r"GNUNET_CRYPTO_hpke_kem_encaps \(")])

proto("transport-tcp", "TCP communicator protocol", "other",
      desc="Elligator DHKEM handshake to the peer's EdDSA key, EdDSA-signed "
      "handshake/ack/rekey messages, AES-256-CTR stream with per-box "
      "HMAC-SHA512, HKDF-derived keys and periodic rekeying.",
      used_by="transport", refs=["dhkem-x25519-elligator-hkdf-sha256",
                                 "elligator2", "ed25519", "aes-256-ctr",
                                 "hmac-sha512", "hkdf-sha256", "sha-512"],
      ev=[occ(TCP, r"gnunet-communicator-tcp-key"),
          occ(TCP, r"GNUNET_SIGNATURE_PURPOSE_COMMUNICATOR_TCP_HANDSHAKE\)")])

proto("transport-udp", "UDP communicator protocol", "other",
      desc="Elligator DHKEM key exchange, EdDSA-signed handshakes and "
      "broadcasts, AES-256-GCM per packet with keys/IVs from HKDF-SHA256, "
      "rekeying.", used_by="transport",
      refs=["dhkem-x25519-elligator-hkdf-sha256", "elligator2", "ed25519",
            "aes-256-gcm", "hkdf-sha256", "sha-512"],
      ev=[occ(UDP, r"gnunet-communicator-udp-iv"),
          occ(UDP, r"GNUNET_SIGNATURE_PURPOSE_COMMUNICATOR_UDP_HANDSHAKE\)")])

proto("transport-libp2p", "libp2p communicator protocol", "other",
      desc="TCP-communicator framing (Elligator KEM, EdDSA signatures, "
      "AES-256-CTR + HMAC-SHA512) carried over libp2p.", used_by="transport",
      refs=["dhkem-x25519-elligator-hkdf-sha256", "ed25519", "aes-256-ctr",
            "hmac-sha512", "hkdf-sha256"],
      ev=[occ(P2P, r"gcry_cipher_open \(cipher")])

TLS13_SUITES = [
    {"name": "TLS_AES_128_GCM_SHA256", "identifiers": ["0x13,0x01"],
     "algorithms": ["crypto/algorithm/aes-128-gcm",
                    "crypto/algorithm/sha-256"]},
    {"name": "TLS_AES_256_GCM_SHA384", "identifiers": ["0x13,0x02"],
     "algorithms": ["crypto/algorithm/aes-256-gcm",
                    "crypto/algorithm/sha-384"]},
    {"name": "TLS_CHACHA20_POLY1305_SHA256", "identifiers": ["0x13,0x03"],
     "algorithms": ["crypto/algorithm/chacha20-poly1305",
                    "crypto/algorithm/sha-256"]},
    {"name": "TLS_AES_128_CCM_SHA256", "identifiers": ["0x13,0x04"],
     "algorithms": ["crypto/algorithm/aes-128-ccm",
                    "crypto/algorithm/sha-256"]},
]
proto("transport-http3", "HTTP/3 communicator (QUIC + TLS 1.3)", "tls",
      version="1.3", suites=TLS13_SUITES,
      desc="QUIC via ngtcp2 with GnuTLS, restricted to TLS 1.3, the four "
      "cipher suites listed, and groups X25519/P-256/P-384/P-521. Server "
      "certificate from gnunet-transport-certificate-creation (self-signed).",
      used_by="transport",
      notes="Built only when ngtcp2, ngtcp2_crypto_gnutls, nghttp3 and "
      "GnuTLS are all found.",
      refs=["x25519", "ecdh-p-256", "ecdh-p-384", "ecdh-p-521",
            "rsassa-pss", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305",
            "aes-128-ccm", "sha-256", "sha-384"],
      ev=[occ(H3, r"define PRIORITY \"NORMAL:-VERS-ALL:\+VERS-TLS1.3:")])

proto("transport-quic", "QUIC communicator (quiche, experimental)", "tls",
      version="1.3",
      desc="QUIC/TLS 1.3 via quiche (BoringSSL). Peer verification is "
      "disabled and the certificate is loaded from ./cert.crt / ./cert.key.",
      used_by="transport", refs=[],
      notes="Built only with -Dexperimental=true and libquiche; TLS "
      "authentication is effectively off (quiche_config_verify_peer false).",
      ev=[occ(QUIC, r"quiche_config_verify_peer \(config, false\)"),
          occ(QUIC, r"quiche_config_load_cert_chain_from_pem_file")])

proto("transport-dv", "Transport distance-vector (DV) boxes", "other",
      desc="End-to-end encryption of multi-hop transport messages: DHKEM to "
      "the target's EdDSA key, XChaCha20-Poly1305 box, EdDSA-signed DV "
      "initiator, hop and ephemeral records.", used_by="transport",
      refs=["dhkem-x25519-hkdf-sha256", "xchacha20-poly1305", "ed25519",
            "sha-512"],
      ev=[occ(TSVC, r"GNUNET_SIGNATURE_PURPOSE_TRANSPORT_DV_INITIATOR"),
          occ(TSVC, r"GNUNET_CRYPTO_aead_decrypt \(")])

proto("cadet-axolotl", "CADET tunnel encryption (Axolotl ratchet)", "other",
      desc="Double-ratchet (Axolotl) end-to-end tunnels: X25519 ratchet "
      "with the peers' EdDSA keys mapped to X25519, GNUnet HKDF chain "
      "keys, XChaCha20-Poly1305 payloads, HMAC-SHA512 header MACs.",
      used_by="cadet",
      refs=["x25519", "ed25519", "hkdf-gnunet", "xchacha20-poly1305",
            "hmac-sha512", "sha-512"],
      ev=[occ(CADET, r"\"axolotl ratchet\""),
          occ(CADET, r"GNUNET_CRYPTO_ecdh_eddsa \(")])

proto("messenger-epochs", "Messenger group-key epochs", "other",
      desc="Group keys per epoch delivered to members with HPKE one-shot "
      "seal, message encryption with XChaCha20-Poly1305, HKDF and HMAC "
      "derived keys, messages signed with the member's identity key "
      "(EdDSA or ECDSA, possibly blinded).", used_by="messenger",
      refs=["hpke", "xchacha20-poly1305", "hkdf-gnunet", "hmac-sha512",
            "ed25519", "ecdsa-ed25519-sha512", "sha-512"],
      ev=[occ("src/service/messenger/messenger_api_epoch_group.c",
              r"GNUNET_CRYPTO_hkdf_gnunet \("),
          occ(MSG, r"GNUNET_CRYPTO_hpke_open_oneshot \(")])

proto("gns-rfc9498", "GNU Name System record protection (RFC 9498)", "other",
      desc="Record sets are encrypted and signed under a blinded zone key. "
      "PKEY zones: ECDSA + AES-256-CTR; EDKEY zones: EdDSA + "
      "XSalsa20-Poly1305; keys/IVs from the GNUnet HKDF; revocations need an "
      "Argon2id proof of work.",
      used_by="gnsrecord, gns, namestore, zonemaster, revocation",
      refs=["rfc9498-key-blinding", "ecdsa-ed25519-sha512", "ed25519",
            "aes-256-ctr", "xsalsa20-poly1305", "hkdf-gnunet", "argon2id",
            "sha-512", "sha-256"],
      ev=[occ(GNSC, r"GNUNET_SIGNATURE_PURPOSE_GNS_RECORD_SIGN"),
          occ("src/lib/gnsrecord/gnsrecord_pow.c",
              r"GNUNET_SIGNATURE_PURPOSE_GNS_REVOCATION")])

proto("fs-ecrs", "File-sharing encoding (ECRS: CHK blocks, UBlocks)", "other",
      desc="Content-hash-key (convergent) encryption: each block is "
      "encrypted with XChaCha20-Poly1305 under a key equal to its SHA-512 "
      "hash and stored under the hash of the ciphertext. Keyword/namespace "
      "UBlocks are encrypted with GNUnet-HKDF keys and signed with derived "
      "EdDSA keys.", used_by="fs",
      notes="Convergent encryption by design: identical plaintext blocks "
      "produce identical ciphertext.",
      refs=["sha-512", "xchacha20-poly1305", "hkdf-gnunet", "ed25519",
            "rfc9498-key-blinding"],
      ev=[occ("src/service/fs/fs_tree.c", r"GNUNET_CRYPTO_hash \(pt_block"),
          occ("src/service/fs/fs_publish_ublock.c",
              r"GNUNET_CRYPTO_aead_encrypt \(")])

proto("gns-proxy-tls", "gnunet-gns-proxy HTTPS interception", "tls",
      desc="SOCKS proxy terminating TLS for GNS names with per-name "
      "certificates minted on the fly (libmicrohttpd/GnuTLS server side) "
      "and re-originating to the origin with libcurl, pinning against "
      "GNS-published TLSA (DANE) records when present (CURLOPT_SSL_VERIFYPEER "
      "is then disabled in favour of the DANE check).",
      used_by="gns", notes="TLS versions and suites follow the "
      "GnuTLS/libcurl defaults; the proxy sets none itself.",
      refs=["rsassa-pkcs1v15-sha512", "rsa-1024", "rsa-3072", "sha-512"],
      ev=[occ(PROXY, r"MHD_OPTION_HTTPS_MEM_CERT"),
          occ(PROXY, r"CURLOPT_SSL_VERIFYPEER"),
          occ(PROXY, r"dane_query")])

proto("reclaim-oidc", "reclaim OpenID Connect", "other",
      desc="OpenID Connect provider over GNS: ID tokens as JWS HS512 "
      "(shared jwt_secret) or RS256 (generated RSA-2048 JWK), PKCE S256, "
      "authorization codes signed with the issuer's identity key.",
      used_by="rest (openid plugin), reclaim",
      refs=["hmac-sha512", "rsassa-pkcs1v15-sha256", "rsa-2048", "sha-256",
            "ed25519", "ecdsa-ed25519-sha512"],
      ev=[occ("src/service/rest/oidc_helper.h", r"JWT_ALG_VALUE_HMAC"),
          occ(OIDC, r"check_code_challenge \(const char")])

# ---------------------------------------------------- related crypto material

material("peer-private-key", "Peer private key (private_key.ecc)",
         "private-key", alg_ref="ed25519", size=256,
         fmt="raw 32-byte Ed25519 seed",
         secured_by="none; plaintext file created owner-read-only (0400)",
         desc="Long-term peer identity at $GNUNET_DATA_HOME/private_key.ecc. "
         "PILS derives per-address ephemeral peer keys from it with "
         "HKDF-SHA256.",
         ev=[occ("src/lib/util/util.conf", r"^PRIVATE_KEY"),
             occ(U + "crypto_ecc_setup.c", r"GNUNET_DISK_PERM_USER_READ")])

material("ego-private-keys", "Ego / GNS zone private keys", "private-key",
         alg_ref="ed25519", size=256,
         fmt="4-byte key type + 32-byte key (ECDSA or EdDSA)",
         secured_by="none; plaintext files, mode 0600",
         desc="One file per ego under $GNUNET_DATA_HOME/identity/egos/; type "
         "PKEY (ECDSA, 65536) or EDKEY (EdDSA, 65556).",
         notes="algorithmRef shows EdDSA; PKEY egos use "
         "crypto/algorithm/ecdsa-ed25519-sha512.",
         ev=[occ("src/service/identity/identity.conf.in", r"^EGODIR"),
             occ("src/service/identity/gnunet-service-identity.c",
                 r"GNUNET_DISK_PERM_USER_READ")])

material("gns-proxy-ca-key", "GNS proxy CA key pair", "private-key",
         alg_ref="rsa-1024", fmt="PEM, concatenated into gns_ca_cert.pem",
         secured_by="none; stored unencrypted next to the certificate",
         desc="Key of the local GNS proxy CA. RSA-1024 on the OpenSSL path, "
         "RSA-3072 on the certtool path (crypto/algorithm/rsa-3072). The "
         "proxy also uses it as the subject key of every per-name "
         "certificate.",
         ev=[occ("src/service/gns/gns.conf.in", r"^PROXY_CACERT"),
             occ(SETUPCA, r"cat \$GNSCERT \$GNSCANO")])

material("gns-proxy-ca-passphrase", "Hard-coded CA key passphrase",
         "password", secured_by="n/a (string literal in the setup script)",
         desc="The OpenSSL path of gnunet-gns-proxy-setup-ca encrypts the "
         "new CA key with a fixed passphrase and strips it again right "
         "after; it does not protect the key at rest.",
         ev=[occ(SETUPCA, r"-passout pass:")])

material("transport-tls-key", "Transport HTTPS/HTTP3 TLS key", "private-key",
         alg_ref="rsa-1024", fmt="PEM (KEY_FILE, default https.key)",
         secured_by="none; plaintext file",
         desc="Server key of the HTTP/3 communicator certificate. RSA-1024 on "
         "the OpenSSL path, RSA-3072 on the certtool path.",
         ev=[occ(H3, r"\"KEY_FILE\""),
             occ(TCERT, r"openssl genrsa -out \$KEYFILE 1024")])

material("oidc-jwk", "OIDC RSA JWK (jwk_rsa.json)", "private-key",
         alg_ref="rsa-2048", size=2048, fmt="JWK (JSON)",
         secured_by="none; plaintext file in oidc_dir",
         desc="RS256 signing key of the reclaim OpenID Connect plugin.",
         ev=[occ(OIDCP, r"define OIDC_JWK_RSA_FILENAME")])

material("oidc-jwt-secret", "OIDC HS512 shared secret (jwt_secret)",
         "secret-key", alg_ref="hmac-sha512", fmt="configuration string",
         secured_by="none; read from the GNUnet configuration",
         desc="HMAC key for HS512 ID tokens.",
         ev=[occ(OIDCP, r"\"jwt_secret\"")])

# -------------------------------------------------------------- certificates

cert("gns-proxy-ca", "GNS Proxy CA certificate",
     subject="C=ZZ, L=World, O=GNU, OU=GNUnet, CN=GNS Proxy CA, "
     "emailAddress=bounce@gnunet.org", issuer="(self-signed)",
     sig_ref="rsassa-pkcs1v15-sha256", key_ref="gns-proxy-ca-key",
     desc="Local CA created by gnunet-gns-proxy-setup-ca and imported into "
     "browsers; valid 3650 days (both paths).",
     notes="The template also marks the CA key for encryption and "
     "tls_www_server use. The CA_default section of openssl.cnf names md5, "
     "but `openssl req -x509` as invoked does not read it.",
     ev=[occ(SETUPCA, r"CN=GNS Proxy CA"),
         occ("src/cli/gns/gnunet-gns-proxy-ca.template",
             r"^expiration_days = 3650")])

cert("gns-proxy-leaf", "GNS proxy per-name certificates",
     subject="CN=<GNS name>, O=<from CA>", issuer="GNS Proxy CA",
     sig_ref="rsassa-pkcs1v15-sha512", key_ref="gns-proxy-ca-key",
     ext="none (in memory)",
     desc="Minted at runtime by gnunet-gns-proxy for each intercepted name: "
     "random serial (gnutls_rnd), valid from one hour ago for one year, "
     "SAN dNSName, signed by the CA with SHA-512.",
     notes="Subject key is the CA key itself (gnutls_x509_crt_set_key with "
     "proxy_ca.key), so every leaf certificate shares the CA key pair.",
     ev=[occ(PROXY, r"gnutls_x509_crt_set_key \(request"),
         occ(PROXY, r"gnutls_x509_crt_sign2 \(request")])

cert("transport-https", "Transport HTTPS/HTTP3 self-signed certificate",
     subject="(tool defaults / template)", issuer="(self-signed)",
     sig_ref="rsassa-pkcs1v15-sha256", key_ref="transport-tls-key",
     ext="crt (PEM)",
     desc="Created by gnunet-transport-certificate-creation (CERT_FILE, "
     "default https.crt); 365 days on the OpenSSL path.",
     ev=[occ(TCERT, r"openssl req -batch -days 365"),
         occ(H3, r"gnunet-transport-certificate-creation")])

# ---------------------------------------------------------------- assemble

app = {
    "type": "application", "bom-ref": APP, "name": "GNUnet",
    "version": version, "group": "org.gnu",
    "description": "GNUnet peer-to-peer framework (libgnunetutil and all "
    "subsystems built from src/, including src/contrib).",
    "licenses": [{"license": {"id": "AGPL-3.0-or-later"}}],
    "purl": f"pkg:generic/gnunet@{version}",
    "externalReferences": [
        {"type": "vcs", "url": "git://git.gnunet.org/gnunet.git"},
        {"type": "website", "url": "https://www.gnunet.org/"},
        {"type": "issue-tracker", "url": "https://bugs.gnunet.org/"}],
    "properties": props(git_commit=commit,
                        analysis_scope="src/ (lib, service, cli, plugin, "
                        "contrib); test, perf and benchmark code is not cited "
                        "as evidence")}

deps = [{"ref": APP, "dependsOn": [c["bom-ref"] for c in lib_components],
         "provides": PROVIDES.get(APP, [])}]
for c in lib_components:
    d = {"ref": c["bom-ref"]}
    if PROVIDES.get(c["bom-ref"]):
        d["provides"] = PROVIDES[c["bom-ref"]]
    deps.append(d)

bom = {
    "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
    "metadata": {
        "timestamp": datetime.datetime.now(datetime.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lifecycles": [{"phase": "pre-build"}],
        "tools": {"components": [{"type": "application",
                                  "name": "manual source review assisted "
                                  "by LLM"}]},
        "component": app},
    "components": lib_components + COMPONENTS,
    "dependencies": deps,
}
with open(OUT, "w", encoding="utf-8") as f:
    json.dump(bom, f, indent=2, ensure_ascii=False)
    f.write("\n")
kinds = {}
for c in COMPONENTS:
    k = c["cryptoProperties"]["assetType"]
    kinds[k] = kinds.get(k, 0) + 1
print(f"wrote {OUT}: {len(lib_components)} libraries/tools, {kinds}")
